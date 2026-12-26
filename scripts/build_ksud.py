#!/usr/bin/env python3
"""Embed all <crc>.ko modules into one ksud build and generate ksud_table.csv."""
from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

TABLE_FIELDS = [
    "crc",
    "crc_group",
    "module_layout_crc",
    "module_file",
    "kmi",
    "kernel_release",
    "kernel_commit",
    "build_id",
    "rom_release",
    "rom_version",
    "runtime_version",
    "build_date",
    "source_mode",
    "source_ref_build_id",
    "source_ref_kernel_release",
]


def run(cmd, cwd=None, env=None, timeout=None, shell=False):
    print("+", cmd if shell else " ".join(str(x) for x in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, check=True, shell=shell)


def fetch_repo(url: str, tag: str, dest: Path) -> None:
    if (dest / ".git").exists():
        return
    run(["git", "clone", "--branch", tag, url, str(dest)])


def load_csv_rows(path: Path | None) -> dict[str, dict]:
    if not path or not path.is_file():
        return {}
    with path.open(newline="") as f:
        return {
            row["crc"].strip(): row
            for row in csv.DictReader(f)
            if row.get("crc", "").strip()
        }


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", required=True)
    ap.add_argument("--modules-dir", required=True)
    ap.add_argument("--previous-table", default=None)
    ap.add_argument("--kernelsu-url", required=True)
    ap.add_argument("--kernelsu-tag", required=True)
    ap.add_argument("--out-dir", default="dist")
    ap.add_argument("--work-dir", default="work")
    ap.add_argument("--kernelsu-src", default=None)
    ap.add_argument("--root", default=str(root))
    args = ap.parse_args()

    root_dir = Path(args.root)
    meta = json.loads(Path(args.meta).read_text())
    new_by_crc = {e["crc"]: e for e in meta.get("entries", [])}
    prev_by_crc = load_csv_rows(Path(args.previous_table) if args.previous_table else None)

    modules_dir = Path(args.modules_dir)
    modules = sorted(modules_dir.glob("*.ko"))
    if not modules:
        raise RuntimeError(f"no .ko files found in {modules_dir}")

    out_dir = Path(args.out_dir).resolve()
    work_dir = Path(args.work_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    ksu_src = (
        Path(args.kernelsu_src).resolve()
        if args.kernelsu_src
        else work_dir / "kernelsu"
    )
    if not args.kernelsu_src:
        fetch_repo(args.kernelsu_url, args.kernelsu_tag, ksu_src)
    if not (ksu_src / "userspace/ksud").is_dir():
        raise RuntimeError(f"KernelSU source is invalid: {ksu_src}")

    asset_dir = ksu_src / "userspace/ksud/bin/aarch64"
    asset_dir.mkdir(parents=True, exist_ok=True)
    for old in asset_dir.glob("*_kernelsu.ko"):
        old.unlink()
    for ko in modules:
        crc = ko.stem
        shutil.copy2(ko, asset_dir / f"{crc}_kernelsu.ko")

    env = os.environ.copy()
    ndk = env.get("ANDROID_NDK_HOME") or env.get("ANDROID_NDK_ROOT")
    if ndk:
        candidates = [
            Path(ndk) / "toolchains/llvm/prebuilt/linux-x86_64/lib",
            Path(ndk) / "toolchains/rust/lib",
        ]
        for lib_dir in candidates:
            if any(lib_dir.glob("libclang.so*")):
                env.setdefault("LIBCLANG_PATH", str(lib_dir))
                break
    setup_script = ksu_src / ".github/scripts/setup-rust-build.sh"
    if setup_script.is_file():
        build_cmd = (
            "source .github/scripts/setup-rust-build.sh aarch64-linux-android 26 && "
            "cargo build --target aarch64-linux-android --release "
            "--manifest-path userspace/ksud/Cargo.toml"
        )
        run(["bash", "-c", build_cmd], cwd=ksu_src, env=env, timeout=1800)
    else:
        run(
            [
                "cargo",
                "build",
                "--target",
                "aarch64-linux-android",
                "--release",
                "--manifest-path",
                "userspace/ksud/Cargo.toml",
            ],
            cwd=ksu_src,
            env=env,
            timeout=1800,
        )

    ksud_built = ksu_src / "target/aarch64-linux-android/release/ksud"
    if not ksud_built.is_file():
        raise RuntimeError("ksud binary was not generated")
    ksud_data = ksud_built.read_bytes()
    for ko in modules:
        marker = f"{ko.stem}_kernelsu.ko".encode()
        if marker not in ksud_data:
            raise RuntimeError(f"embedded asset not found in ksud: {marker.decode()}")
    shutil.copy2(ksud_built, out_dir / "ksud")

    table_rows = []
    for ko in modules:
        crc = ko.stem
        shutil.copy2(ko, out_dir / ko.name)
        row = {}
        if crc in new_by_crc:
            entry = new_by_crc[crc]
            row = {
                "crc": crc,
                "crc_group": entry.get("crc_group", ""),
                "module_layout_crc": entry.get("module_layout_crc", ""),
                "kernel_release": entry.get("kernel_release", ""),
                "kernel_commit": entry.get("kernel_commit", ""),
                "build_id": entry.get("build_id", ""),
                "rom_release": entry.get("rom_release", ""),
                "rom_version": entry.get("rom_version", ""),
                "runtime_version": entry.get("runtime_version", ""),
                "build_date": entry.get("build_date", ""),
                "source_mode": entry.get("source_mode", ""),
                "source_ref_build_id": entry.get("source_ref_build_id", ""),
                "source_ref_kernel_release": entry.get("source_ref_kernel_release", ""),
            }
        elif crc in prev_by_crc:
            row = dict(prev_by_crc[crc])
        else:
            row = {k: "" for k in TABLE_FIELDS}
            row["crc"] = crc
        row["crc"] = crc
        row["module_file"] = f"{crc}.ko"
        row["kmi"] = crc
        table_rows.append(row)

    table_path = out_dir / "ksud_table.csv"
    with table_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=TABLE_FIELDS)
        w.writeheader()
        for row in sorted(table_rows, key=lambda r: r["crc"]):
            w.writerow({k: row.get(k, "") for k in TABLE_FIELDS})

    print(
        f"[+] ksud built with {len(modules)} embedded modules; "
        f"wrote {table_path.name} and {len(modules)} .ko files to {out_dir}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
