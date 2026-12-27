#!/usr/bin/env python3
"""Extract kernel symbol CRCs from Quest 3 ROM boot images and build a map."""
from __future__ import annotations

import argparse
import bz2
import csv
import hashlib
import json
import lzma
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from elftools.elf.elffile import ELFFile

UA = "ksud-quest3-crc-map/1.0"
BASE_ADDRESS = "0xffffffc008000000"
OCULUS_REPO_URL = "https://github.com/facebookincubator/oculus-linux-kernel.git"
OCULUS_BRANCH = "oculus-quest3-kernel-master"
MAP_FIELDS = [
    "seq",
    "build_id",
    "release",
    "system_version",
    "runtime_version",
    "build_date",
    "kernel_release",
    "kernel_commit",
    "export_count",
    "module_layout_crc",
    "crc_group",
    "crc_fingerprint",
    "error",
]
PRINT_LOCK = threading.Lock()


def log(message: str) -> None:
    with PRINT_LOCK:
        print(message, flush=True)


class RangeReader:
    def __init__(self, url: str):
        self.url = url
        self.size = self._head_size()

    def _head_size(self) -> int:
        req = urllib.request.Request(self.url, method="HEAD", headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return int(resp.headers.get("Content-Length") or 0)

    def _request(self, start: int, end: int) -> bytes:
        last = None
        for attempt in range(5):
            req = urllib.request.Request(
                self.url,
                headers={
                    "User-Agent": UA,
                    "Range": f"bytes={start}-{end}",
                    "Accept-Encoding": "identity",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=120) as resp:
                    data = resp.read()
                    if resp.status == 206:
                        return data[: end - start + 1]
                    if resp.status == 200 and len(data) >= end + 1:
                        return data[start : end + 1]
                    raise RuntimeError(f"HTTP {resp.status}")
            except Exception as exc:  # noqa: BLE001
                last = exc
                if attempt < 4:
                    import time

                    time.sleep(1 + attempt)
        raise RuntimeError(f"range request failed {start}-{end}: {last}")

    def read(self, start: int, length: int) -> bytes:
        if length <= 0:
            return b""
        out = bytearray()
        pos = start
        remaining = length
        while remaining > 0:
            chunk = min(remaining, 16 * 1024 * 1024)
            out += self._request(pos, pos + chunk - 1)
            pos += chunk
            remaining -= chunk
        return bytes(out)


class RemoteRawIO:
    def __init__(self, reader: RangeReader):
        self.reader = reader
        self.pos = 0

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def tell(self) -> int:
        return self.pos

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if whence == os.SEEK_CUR:
            offset += self.pos
        elif whence == os.SEEK_END:
            offset += self.reader.size
        self.pos = max(0, offset)
        return self.pos

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = self.reader.size - self.pos
        size = min(size, self.reader.size - self.pos)
        if size <= 0:
            return b""
        data = self.reader.read(self.pos, size)
        self.pos += len(data)
        return data


def locate_payload_offset(reader: RangeReader) -> int:
    head = reader.read(0, 4)
    if head == b"CrAU":
        return 0
    if head[:4] != b"PK\x03\x04":
        raise RuntimeError("remote file is neither OTA ZIP nor payload.bin")
    with zipfile.ZipFile(RemoteRawIO(reader)) as zf:
        info = zf.getinfo("payload.bin")
        if info.compress_type != zipfile.ZIP_STORED:
            raise RuntimeError("payload.bin must be stored uncompressed")
        offset = info.header_offset
        lh = reader.read(offset, 30)
        if lh[:4] != b"PK\x03\x04":
            raise RuntimeError("bad payload.bin local header")
        name_len = struct.unpack_from("<H", lh, 26)[0]
        extra_len = struct.unpack_from("<H", lh, 28)[0]
        return offset + 30 + name_len + extra_len


def read_varint(buf: bytes, pos: int, end: int):
    value = 0
    shift = 0
    start = pos
    while pos < end and shift <= 63:
        b = buf[pos]
        pos += 1
        value |= (b & 0x7F) << shift
        if not (b & 0x80):
            return value, pos - start
        shift += 7
    return None


def scan_proto(buf: bytes, start: int, end: int, visit) -> None:
    pos = start
    while pos < end:
        got = read_varint(buf, pos, end)
        if not got:
            break
        tag, n = got
        pos += n
        wire = tag & 7
        field = tag >> 3
        if wire == 0:
            got = read_varint(buf, pos, end)
            if not got:
                break
            val, n = got
            pos += n
            if not visit(field, wire, val, 0, 0):
                return
        elif wire == 1:
            if pos + 8 > end:
                break
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
            if not visit(field, wire, val, 0, 0):
                return
        elif wire == 2:
            got = read_varint(buf, pos, end)
            if not got:
                break
            length, n = got
            pos += n
            if length < 0 or pos + length > end:
                break
            ds, de = pos, pos + length
            pos = de
            if not visit(field, wire, length, ds, de):
                return
        elif wire == 5:
            if pos + 4 > end:
                break
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            if not visit(field, wire, val, 0, 0):
                return
        else:
            break


def parse_op(buf: bytes, start: int, end: int):
    op = {"type": 0, "data_offset": 0, "data_length": 0, "extents": []}

    def visit(field, wire, num, ds, de):
        if field == 1 and wire == 0:
            op["type"] = int(num)
        elif field == 2 and wire == 0:
            op["data_offset"] = int(num)
        elif field == 3 and wire == 0:
            op["data_length"] = int(num)
        elif field == 6 and wire == 2:
            sb = nb = 0

            def ext(ef, ew, en, eds, ede):
                nonlocal sb, nb
                if ef == 1 and ew == 0:
                    sb = int(en)
                elif ef == 2 and ew == 0:
                    nb = int(en)
                return True

            scan_proto(buf, ds, de, ext)
            if nb > 0:
                op["extents"].append((sb, nb))
        return True

    scan_proto(buf, start, end, visit)
    return op if op["extents"] else None


def parse_payload(reader: RangeReader, payload_start: int):
    header = reader.read(payload_start, 24)
    if header[:4] != b"CrAU":
        raise RuntimeError("invalid payload magic")
    manifest_size = struct.unpack_from(">Q", header, 12)[0]
    sig_size = struct.unpack_from(">I", header, 20)[0]
    manifest = reader.read(payload_start + 24, manifest_size)
    data_base = payload_start + 24 + manifest_size + sig_size
    block_size = 4096
    partitions = {}

    def top(field, wire, num, ds, de):
        nonlocal block_size
        if field == 3 and wire == 0:
            block_size = int(num)
        elif field == 13 and wire == 2:
            name = ""
            ops = []

            def part(pf, pw, pn, pds, pde):
                nonlocal name
                if pf == 1 and pw == 2:
                    name = manifest[pds:pde].decode("utf-8", "replace")
                elif pf == 8 and pw == 2:
                    op = parse_op(manifest, pds, pde)
                    if op:
                        ops.append(op)
                return True

            scan_proto(manifest, ds, de, part)
            if name:
                partitions[name] = ops
        return True

    scan_proto(manifest, 0, len(manifest), top)
    return {
        "block_size": block_size if block_size > 0 else 4096,
        "partitions": partitions,
        "data_base": data_base,
    }


def extract_boot_enough_for_kernel(url: str, work: Path) -> Path:
    reader = RangeReader(url)
    payload_start = locate_payload_offset(reader)
    meta = parse_payload(reader, payload_start)
    ops = meta["partitions"].get("boot")
    if not ops:
        raise RuntimeError("payload has no boot partition")
    block_size = meta["block_size"]
    total = max(
        (sb + nb) * block_size for op in ops for sb, nb in op["extents"]
    )
    boot = bytearray(total)

    def overlaps(op, lo, hi):
        return any(
            sb * block_size < hi and (sb + nb) * block_size > lo
            for sb, nb in op["extents"]
        )

    def download_ops(indices):
        selected = [
            idx
            for idx in sorted(set(indices))
            if ops[idx]["data_length"] > 0 and ops[idx]["type"] not in (6, 7)
        ]
        if not selected:
            return
        blob = b""
        blob_start = min(ops[idx]["data_offset"] for idx in selected)
        blob_end = max(
            ops[idx]["data_offset"] + ops[idx]["data_length"] for idx in selected
        )
        total_data = sum(ops[idx]["data_length"] for idx in selected)
        if blob_end - blob_start <= total_data + 16 * 1024 * 1024:
            blob = reader.read(meta["data_base"] + blob_start, blob_end - blob_start)
        for idx in selected:
            op = ops[idx]
            typ = op["type"]
            if typ not in (0, 1, 8):
                raise RuntimeError(f"unsupported payload op type {typ} for boot")
            if blob:
                off = op["data_offset"] - blob_start
                raw = blob[off : off + op["data_length"]]
            else:
                raw = reader.read(
                    meta["data_base"] + op["data_offset"], op["data_length"]
                )
            data = raw if typ == 0 else (bz2.decompress(raw) if typ == 1 else lzma.decompress(raw))
            pos = 0
            for sb, nb in op["extents"]:
                off = sb * block_size
                length = nb * block_size
                chunk = data[pos : pos + length]
                if len(chunk) != length:
                    raise RuntimeError("short decompressed boot chunk")
                boot[off : off + length] = chunk
                pos += length

    header_ops = [i for i, op in enumerate(ops) if overlaps(op, 0, 8192)] or [0]
    download_ops(header_ops)
    if boot[:8] != b"ANDROID!":
        raise RuntimeError("no Android boot magic")
    header_version = struct.unpack_from("<I", boot, 40)[0]
    page_size = 4096 if header_version >= 3 else (struct.unpack_from("<I", boot, 36)[0] or 2048)
    kernel_size = struct.unpack_from("<I", boot, 8)[0]
    kernel_end = page_size + kernel_size
    need = set(header_ops)
    for i, op in enumerate(ops):
        if overlaps(op, 0, kernel_end):
            need.add(i)
    download_ops(need)
    boot_path = work / "boot.img"
    boot_path.write_bytes(boot)
    return boot_path


def extract_kernel(boot_path: Path, out_kernel: Path) -> str:
    data = boot_path.read_bytes()
    if data[:8] != b"ANDROID!":
        raise RuntimeError("not an Android boot image")
    header_version = struct.unpack_from("<I", data, 40)[0]
    page_size = 4096 if header_version >= 3 else (struct.unpack_from("<I", data, 36)[0] or 2048)
    kernel_size = struct.unpack_from("<I", data, 8)[0]
    kernel = data[page_size : page_size + kernel_size]
    if kernel[0x38:0x3C] != b"ARMd":
        if kernel[:2] == b"\x1f\x8b":
            import gzip

            kernel = gzip.decompress(kernel)
        else:
            raise RuntimeError("kernel is not raw ARM64 Image")
    out_kernel.write_bytes(kernel)
    pos = 0
    while True:
        idx = kernel.find(b"Linux version ", pos)
        if idx < 0:
            break
        pos = idx + 14
        rest = kernel[pos:]
        end = len(rest)
        for i, ch in enumerate(rest):
            if ch in (0, 10, 13, 32):
                end = i
                break
        release = rest[:end].decode("ascii", "replace")
        if release and "%" not in release:
            return release
    raise RuntimeError("cannot determine kernel release")


def parse_crc_map(elf_path: Path) -> dict[str, int]:
    with open(elf_path, "rb") as f:
        elf = ELFFile(f)
        syms = {}
        for sec in elf.iter_sections():
            if sec["sh_type"] == "SHT_SYMTAB":
                for s in sec.iter_symbols():
                    if s.name and s["st_value"]:
                        syms[s.name] = s["st_value"]
        segs = [
            (seg["p_vaddr"], seg["p_vaddr"] + seg["p_filesz"], seg["p_offset"])
            for seg in elf.iter_segments()
            if seg["p_type"] == "PT_LOAD"
        ]

        def read(addr: int, n: int) -> bytes:
            out = b""
            while n > 0:
                for va, ve, off in segs:
                    if va <= addr < ve:
                        take = min(n, ve - addr)
                        f.seek(off + (addr - va))
                        out += f.read(take)
                        addr += take
                        n -= take
                        break
                else:
                    raise RuntimeError(f"address {addr:#x} not mapped")
            return out

        def cstr(addr: int, maxlen: int = 256) -> str:
            out = b""
            for i in range(maxlen):
                c = read(addr + i, 1)
                if c == b"\0":
                    break
                out += c
            return out.decode("utf-8", "replace")

        def parse_table(start: int, end: int, crc_start: int) -> dict[str, int]:
            result = {}
            addr = start
            idx = 0
            while addr < end:
                vo, no, nso = struct.unpack("<iii", read(addr, 12))
                name = cstr(addr + 4 + no)
                crc = struct.unpack("<I", read(crc_start + idx * 4, 4))[0]
                result[name] = crc
                addr += 12
                idx += 1
            return result

        result = {}
        specs = [
            ("__start___ksymtab", "__stop___ksymtab", "__start___kcrctab"),
            ("__start___ksymtab_gpl", "__stop___ksymtab_gpl", "__start___kcrctab_gpl"),
            ("__start___ksymtab_unused", "__stop___ksymtab_unused", "__start___kcrctab_unused"),
            ("__start___ksymtab_unused_gpl", "__stop___ksymtab_unused_gpl", "__start___kcrctab_unused_gpl"),
            ("__start___ksymtab_gpl_future", "__stop___ksymtab_gpl_future", "__start___kcrctab_gpl_future"),
        ]
        for start_name, stop_name, crc_name in specs:
            if start_name in syms and stop_name in syms and crc_name in syms:
                if syms[stop_name] > syms[start_name]:
                    result.update(
                        parse_table(syms[start_name], syms[stop_name], syms[crc_name])
                    )
        return result


def load_commit_map(repo: Path) -> dict[str, str]:
    if not (repo / ".git").exists():
        return {}
    try:
        text = subprocess.check_output(
            ["git", "-C", str(repo), "log", "--all", "--format=%H\t%s"],
            text=True,
            timeout=120,
        )
    except Exception:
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


def ensure_commit_map(repo: Path, repo_url: str, branch: str) -> dict[str, str]:
    try:
        if not (repo / ".git").exists():
            repo.parent.mkdir(parents=True, exist_ok=True)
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
                    str(repo),
                ],
                check=True,
                timeout=180,
            )
        else:
            subprocess.run(
                [
                    "git",
                    "-C",
                    str(repo),
                    "fetch",
                    "-q",
                    "--filter=tree:0",
                    "origin",
                    branch,
                ],
                check=True,
                timeout=180,
            )
    except Exception as exc:  # noqa: BLE001
        log(f"[!] cannot refresh oculus commit map: {exc}")
    return load_commit_map(repo)


def build_tag(build_id: str) -> str:
    return f"{build_id[:7]}.{int(build_id[7:13])}.{int(build_id[13:17])}"


def process_build(row: dict, cache_dir: Path, commits: dict):
    bid = row["build_id"]
    cache_file = cache_dir / f"{bid}.json"
    if cache_file.exists():
        data = json.loads(cache_file.read_text())
        kernel_release = data["kernel_release"]
        crc_map = {k: int(v) for k, v in data["crc_map"].items()}
        cached = True
    else:
        cached = False
        with tempfile.TemporaryDirectory(prefix=f"q3crc-{bid}-") as td:
            wd = Path(td)
            boot = extract_boot_enough_for_kernel(row["url"], wd)
            kernel = wd / "kernel.Image"
            kernel_release = extract_kernel(boot, kernel)
            elf = wd / "vmlinux.elf"
            subprocess.run(
                ["vmlinux-to-elf", "--base-address", BASE_ADDRESS, str(kernel), str(elf)],
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=240,
            )
            crc_map = parse_crc_map(elf)
            if not crc_map:
                raise RuntimeError("no exported symbols recovered")
            tmp_cache = cache_file.with_suffix(".json.tmp")
            tmp_cache.write_text(
                json.dumps(
                    {
                        "build_id": bid,
                        "kernel_release": kernel_release,
                        "crc_map": {k: crc_map[k] for k in sorted(crc_map)},
                    },
                    separators=(",", ":"),
                )
            )
            os.replace(tmp_cache, cache_file)
    digest = hashlib.sha256()
    for name in sorted(crc_map):
        digest.update(f"{name}\t{crc_map[name]:08x}\n".encode())
    fingerprint = digest.hexdigest()[:16]
    export_count = len(crc_map)
    ml = crc_map.get("module_layout", 0)
    return {
        "build_id": bid,
        "release": row.get("release", ""),
        "system_version": row.get("version", ""),
        "runtime_version": row.get("runtime_version", ""),
        "build_date": row.get("build_date", ""),
        "kernel_release": kernel_release,
        "kernel_commit": commits.get(build_tag(bid), ""),
        "export_count": export_count,
        "module_layout_crc": f"0x{ml:08x}",
        "crc_fingerprint": fingerprint,
        "cached": cached,
    }


def load_existing_mapping(path: Path) -> dict[str, dict]:
    existing = {}
    if not path.is_file() or path.stat().st_size == 0:
        return existing
    with path.open(newline="") as f:
        for row in csv.DictReader(f):
            bid = row.get("build_id", "").strip()
            if not (len(bid) == 17 and bid.isdigit()):
                continue
            if not row.get("crc_fingerprint", "").strip():
                continue
            if row.get("error", "").strip():
                continue
            existing[bid] = {field: row.get(field, "") for field in MAP_FIELDS}
    return existing


def write_group_table(path: Path, cache_file: Path) -> bool:
    if not cache_file.is_file():
        return False
    data = json.loads(cache_file.read_text())
    crc_map = data.get("crc_map", {})
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w") as f:
        f.write("symbol\tcrc\n")
        for name in sorted(crc_map):
            f.write(f"{name}\t0x{int(crc_map[name]):08x}\n")
    return True


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--roms", default=str(Path(__file__).resolve().parent.parent / "roms.tsv"))
    ap.add_argument("--out-dir", default=str(Path(__file__).resolve().parent.parent))
    ap.add_argument("--cache-dir", default=str(Path.home() / ".cache" / "ksud-quest3" / "roms"))
    ap.add_argument("--git-repo", default=None)
    ap.add_argument("--oculus-repo-url", default=OCULUS_REPO_URL)
    ap.add_argument("--oculus-branch", default=OCULUS_BRANCH)
    ap.add_argument("--min-build", default="51943020036500520")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--only", nargs="*", help="optional build id subset")
    ap.add_argument("--force", action="store_true", help="reprocess builds already mapped")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir)
    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "crc_groups").mkdir(parents=True, exist_ok=True)
    map_path = out_dir / "rom_crc_map.csv"
    existing = load_existing_mapping(map_path)
    git_repo = (
        Path(args.git_repo)
        if args.git_repo
        else root / ".cache/oculus-kernel-log"
    )
    commits = ensure_commit_map(git_repo, args.oculus_repo_url, args.oculus_branch)

    rows = []
    with open(args.roms, newline="") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            bid = row.get("build_id", "")
            if not (len(bid) == 17 and bid.isdigit()):
                continue
            if args.only:
                if bid not in args.only:
                    continue
            elif int(bid) < int(args.min_build):
                continue
            rows.append(row)
    rows.sort(key=lambda r: int(r["build_id"]))

    if args.force or not existing:
        pending = list(rows)
    else:
        pending = [row for row in rows if row["build_id"] not in existing]

    log(
        f"[*] roms={len(rows)} existing={len(existing)} pending={len(pending)} "
        f"workers={args.workers}"
    )
    if not pending:
        log("[*] no new builds to process")
        return 0

    results = {}
    errors = {}
    start = time.time()

    def run(row):
        bid = row["build_id"]
        t0 = time.time()
        try:
            res = process_build(row, cache_dir, commits)
            log(
                f"[+] {bid} {res['kernel_release']} ml={res['module_layout_crc']} "
                f"fp={res['crc_fingerprint']} ({'cache' if res['cached'] else 'rom'}, {time.time()-t0:.1f}s)"
            )
            return bid, res
        except Exception as exc:  # noqa: BLE001
            log(f"[!] {bid} failed after {time.time()-t0:.1f}s: {exc}")
            return bid, exc

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = [pool.submit(run, row) for row in pending]
        for i, fut in enumerate(as_completed(futures), 1):
            bid, value = fut.result()
            if isinstance(value, Exception):
                errors[bid] = str(value)
            else:
                results[bid] = value
            log(f"[*] progress {i}/{len(pending)}")

    if results:
        fingerprint_to_group = {}
        max_group = 0
        for bid in sorted(existing, key=int):
            row = existing[bid]
            fp = row.get("crc_fingerprint", "").strip()
            gid = row.get("crc_group", "").strip()
            if fp and re.fullmatch(r"g\d+", gid):
                max_group = max(max_group, int(gid[1:]))
                fingerprint_to_group.setdefault(fp, gid)
        for bid in sorted(existing, key=int):
            row = existing[bid]
            fp = row.get("crc_fingerprint", "").strip()
            if fp and fp not in fingerprint_to_group:
                max_group += 1
                fingerprint_to_group[fp] = f"g{max_group}"
                row["crc_group"] = fingerprint_to_group[fp]
        for bid in sorted(results, key=int):
            res = results[bid]
            fp = res["crc_fingerprint"]
            if fp not in fingerprint_to_group:
                max_group += 1
                fingerprint_to_group[fp] = f"g{max_group}"
            res["crc_group"] = fingerprint_to_group[fp]

        merged = dict(existing)
        for bid, res in results.items():
            merged[bid] = {
                "seq": "",
                "build_id": bid,
                "release": res.get("release", ""),
                "system_version": res.get("system_version", ""),
                "runtime_version": res.get("runtime_version", ""),
                "build_date": res.get("build_date", ""),
                "kernel_release": res.get("kernel_release", ""),
                "kernel_commit": res.get("kernel_commit", ""),
                "export_count": str(res.get("export_count", "")),
                "module_layout_crc": res.get("module_layout_crc", ""),
                "crc_group": res.get("crc_group", ""),
                "crc_fingerprint": res.get("crc_fingerprint", ""),
                "error": "",
            }
        sorted_ids = sorted(merged, key=int)
        for seq, bid in enumerate(sorted_ids, 1):
            merged[bid]["seq"] = str(seq)

        with map_path.open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=MAP_FIELDS)
            w.writeheader()
            for bid in sorted_ids:
                w.writerow({k: merged[bid].get(k, "") for k in MAP_FIELDS})

        groups: dict[str, list[dict]] = {}
        for bid in sorted_ids:
            row = merged[bid]
            gid = row.get("crc_group", "").strip()
            fp = row.get("crc_fingerprint", "").strip()
            if gid and fp and not row.get("error", "").strip():
                groups.setdefault(gid, []).append(row)
        with (out_dir / "crc_groups.csv").open("w", newline="") as f:
            w = csv.writer(f)
            w.writerow(
                [
                    "crc_group",
                    "crc_fingerprint",
                    "module_layout_crc",
                    "export_count",
                    "build_count",
                    "first_build",
                    "last_build",
                    "kernel_releases",
                    "builds",
                ]
            )
            for gid in sorted(groups, key=lambda x: int(x[1:])):
                items = groups[gid]
                releases = sorted(
                    {x.get("kernel_release", "") for x in items if x.get("kernel_release", "")}
                )
                w.writerow(
                    [
                        gid,
                        items[0].get("crc_fingerprint", ""),
                        items[0].get("module_layout_crc", ""),
                        items[0].get("export_count", ""),
                        len(items),
                        items[0].get("build_id", ""),
                        items[-1].get("build_id", ""),
                        ";".join(releases),
                        ";".join(x.get("build_id", "") for x in items),
                    ]
                )
                group_file = out_dir / "crc_groups" / f"{gid}.tsv"
                if not group_file.exists():
                    wrote = False
                    for item in items:
                        cf = cache_dir / f"{item['build_id']}.json"
                        if write_group_table(group_file, cf):
                            wrote = True
                            break
                    if not wrote:
                        log(f"[!] no cached symbol table for new group {gid}")

    elapsed = time.time() - start
    log(
        f"[*] done: new={len(results)} failed={len(errors)} "
        f"total_mapped={len(existing)+len(results)} elapsed={elapsed:.1f}s"
    )
    if results:
        log(f"[*] wrote {map_path} and {out_dir/'crc_groups.csv'}")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
