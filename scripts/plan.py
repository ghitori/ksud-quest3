#!/usr/bin/env python3
"""Determine new CRC entries to build and select the oldest sourceable ROM build."""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from pathlib import Path

TABLE_NAME = "ksud_table.csv"
OCULUS_REPO_URL = "https://github.com/facebookincubator/oculus-linux-kernel.git"
OCULUS_BRANCH = "oculus-quest3-kernel-master"


def build_tag(build_id: str) -> str:
    return f"{build_id[:7]}.{int(build_id[7:13])}.{int(build_id[13:17])}"


def load_oculus_commit_tags(git_dir: Path, repo_url: str, branch: str) -> dict[str, str]:
    try:
        if not (git_dir / ".git").exists():
            git_dir.parent.mkdir(parents=True, exist_ok=True)
            subprocess.run(
                [
                    "git",
                    "clone",
                    "-q",
                    "--filter=tree:0",
                    "--no-checkout",
                    "--single-branch",
                    "-b",
                    branch,
                    repo_url,
                    str(git_dir),
                ],
                check=True,
                timeout=180,
            )
        else:
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(git_dir),
                    "fetch",
                    "-q",
                    "--filter=tree:0",
                    "origin",
                    branch,
                ],
                check=True,
                timeout=180,
            )
        text = subprocess.check_output(
            ["git", "-C", str(git_dir), "log", "--all", "--format=%H\t%s"],
            text=True,
            timeout=120,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"warning: cannot resolve oculus kernel commits: {exc}", file=sys.stderr)
        return {}
    result = {}
    for line in text.splitlines():
        if "\t" not in line:
            continue
        sha, msg = line.split("\t", 1)
        m = re.search(r"build:\s*([0-9.]+)", msg)
        if m:
            result[m.group(1)] = sha
    return result


def load_config(path: Path) -> dict:
    with path.open() as f:
        cfg = json.load(f)
    return {
        "kernelsu_repo": cfg["kernelsu_repo"],
        "kernelsu_tag": cfg["kernelsu_tag"],
    }


def load_release_crcs(path: Path | None) -> set[str]:
    if not path or not path.is_file() or path.stat().st_size == 0:
        return set()
    try:
        with path.open(newline="") as f:
            return {
                row["crc"].strip()
                for row in csv.DictReader(f)
                if row.get("crc", "").strip()
            }
    except Exception:
        return set()


def kernel_base(release: str) -> str:
    return release.split("-", 1)[0].strip()


def kernel_series(release: str) -> str:
    parts = kernel_base(release).split(".")
    return ".".join(parts[:2])


def pick_fallback_source(target_release: str, target_build_id: str, candidates: list[dict]):
    target_base = kernel_base(target_release)
    target_series = kernel_series(target_release)
    for mode, predicate in (
        ("fallback_same_kernel", lambda c: c["base"] == target_base),
        ("fallback_same_series", lambda c: c["series"] == target_series),
    ):
        matches = [c for c in candidates if predicate(c)]
        if not matches:
            continue
        best = min(
            matches,
            key=lambda c: (
                abs(int(c["build_id"]) - int(target_build_id)),
                int(c["build_id"]),
            ),
        )
        return best, mode
    return None, ""


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(root))
    ap.add_argument("--config", default=None)
    ap.add_argument("--map", dest="map_path", default=None)
    ap.add_argument("--release-table", default=None)
    ap.add_argument("--meta-out", required=True)
    ap.add_argument("--oculus-log-dir", default=None)
    ap.add_argument("--oculus-repo-url", default=OCULUS_REPO_URL)
    ap.add_argument("--oculus-branch", default=OCULUS_BRANCH)
    ap.add_argument("--github-output", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = ap.parse_args()

    root_dir = Path(args.root)
    config = load_config(Path(args.config) if args.config else root_dir / "config.json")
    map_path = Path(args.map_path) if args.map_path else root_dir / "rom_crc_map.csv"
    release_table = Path(args.release_table) if args.release_table else None

    with map_path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    rows = [
        r
        for r in rows
        if r.get("crc_fingerprint", "").strip()
        and not r.get("error", "").strip()
        and r.get("build_id", "").strip().isdigit()
    ]
    rows.sort(key=lambda r: int(r["build_id"]))

    log_dir = (
        Path(args.oculus_log_dir)
        if args.oculus_log_dir
        else root_dir / ".cache/oculus-kernel-log"
    )
    tag_commits = load_oculus_commit_tags(log_dir, args.oculus_repo_url, args.oculus_branch)
    for row in rows:
        if not row.get("kernel_commit", "").strip() and row.get("build_id", "").isdigit():
            row["kernel_commit"] = tag_commits.get(build_tag(row["build_id"]), "")

    groups: dict[str, list[dict]] = {}
    for row in rows:
        groups.setdefault(row["crc_fingerprint"], []).append(row)

    release_crcs = load_release_crcs(release_table)
    project_crcs = set(groups)
    new_crcs = sorted(project_crcs - release_crcs)

    release_to_source: dict[str, dict] = {}
    source_candidates: list[dict] = []
    for row in rows:
        commit = row.get("kernel_commit", "").strip()
        release = row.get("kernel_release", "").strip()
        if not (commit and release):
            continue
        candidate = {
            "commit": commit,
            "build_id": row["build_id"],
            "release": release,
            "base": kernel_base(release),
            "series": kernel_series(release),
        }
        source_candidates.append(candidate)
        release_to_source.setdefault(release, candidate)

    entries = []
    skipped = []
    for crc in new_crcs:
        group_rows = groups[crc]
        selected = None
        commit = ""
        source_mode = ""
        source_ref = None
        for row in group_rows:
            exact = row.get("kernel_commit", "").strip()
            if exact:
                selected = row
                commit = exact
                source_mode = "exact_build"
                source_ref = {
                    "commit": exact,
                    "build_id": row["build_id"],
                    "release": row.get("kernel_release", ""),
                }
                break
            release = row.get("kernel_release", "").strip()
            ref = release_to_source.get(release)
            if ref:
                selected = row
                commit = ref["commit"]
                source_mode = "same_release"
                source_ref = ref
                break
        if not selected:
            oldest = group_rows[0]
            fallback, mode = pick_fallback_source(
                oldest.get("kernel_release", ""), oldest["build_id"], source_candidates
            )
            if fallback:
                selected = oldest
                commit = fallback["commit"]
                source_mode = mode
                source_ref = fallback
        if not selected:
            skipped.append(
                {
                    "crc": crc,
                    "crc_group": group_rows[0].get("crc_group", ""),
                    "reason": "no public or fallback kernel source commit available",
                    "builds": [r["build_id"] for r in group_rows],
                }
            )
            continue
        group_id = selected.get("crc_group", "")
        group_table = root_dir / "crc_groups" / f"{group_id}.tsv"
        if not group_table.is_file():
            skipped.append(
                {
                    "crc": crc,
                    "crc_group": group_id,
                    "reason": f"missing CRC group table {group_table.name}",
                    "builds": [r["build_id"] for r in group_rows],
                }
            )
            continue
        entries.append(
            {
                "crc": crc,
                "crc_group": group_id,
                "crc_table": f"crc_groups/{group_id}.tsv",
                "module_layout_crc": selected.get("module_layout_crc", ""),
                "export_count": selected.get("export_count", ""),
                "build_id": selected["build_id"],
                "rom_release": selected.get("release", ""),
                "rom_version": selected.get("system_version", ""),
                "runtime_version": selected.get("runtime_version", ""),
                "build_date": selected.get("build_date", ""),
                "kernel_release": selected.get("kernel_release", ""),
                "kernel_commit": commit,
                "source_mode": source_mode,
                "source_ref_build_id": source_ref.get("build_id", "") if source_ref else "",
                "source_ref_kernel_release": source_ref.get("release", "") if source_ref else "",
            }
        )

    entries.sort(key=lambda e: e["crc"])
    meta = {
        "kernelsu_repo": config["kernelsu_repo"],
        "kernelsu_tag": config["kernelsu_tag"],
        "release_table_present": bool(release_table and release_table.is_file()),
        "project_crc_count": len(project_crcs),
        "release_covered_count": len(project_crcs & release_crcs),
        "new_crc_count": len(new_crcs),
        "entries": entries,
        "skipped": skipped,
    }
    meta_path = Path(args.meta_out)
    meta_path.parent.mkdir(parents=True, exist_ok=True)
    meta_path.write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")

    matrix = {"include": entries}
    has_work = bool(entries)
    outputs = {
        "has_work": "true" if has_work else "false",
        "matrix": json.dumps(matrix, separators=(",", ":")) if has_work else '{"include":[]}',
        "kernelsu_repo": config["kernelsu_repo"],
        "kernelsu_tag": config["kernelsu_tag"],
        "new_crc_count": len(new_crcs),
        "selected_count": len(entries),
        "skipped_count": len(skipped),
    }
    if args.github_output:
        with Path(args.github_output).open("a") as f:
            for key, value in outputs.items():
                f.write(f"{key}={value}\n")

    print(
        f"project_crcs={len(project_crcs)} covered={len(project_crcs & release_crcs)} "
        f"new={len(new_crcs)} selected={len(entries)} skipped={len(skipped)}"
    )
    for entry in entries:
        print(
            f"  select {entry['crc']} group={entry['crc_group']} "
            f"build={entry['build_id']} kernel={entry['kernel_release']} "
            f"commit={entry['kernel_commit'][:12]} source={entry['source_mode']}"
        )
    for item in skipped:
        print(f"  skip   {item['crc']} group={item['crc_group']} reason={item['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
