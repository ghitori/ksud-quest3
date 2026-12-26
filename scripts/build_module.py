#!/usr/bin/env python3
"""Build one <crc>.ko using a minimal kernel tree and ROM-derived Module.symvers."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

OCULUS_KERNEL_URL = "https://github.com/facebookincubator/oculus-linux-kernel.git"


def run(cmd, cwd=None, env=None, timeout=None):
    print("+", " ".join(str(x) for x in cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, timeout=timeout, check=True)


def fetch_commit(url: str, ref: str, dest: Path, depth: int = 1) -> None:
    if (dest / ".git").exists():
        run(["git", "-C", str(dest), "fetch", "--depth", str(depth), "origin", ref])
    else:
        dest.mkdir(parents=True, exist_ok=True)
        run(["git", "init", "-q", str(dest)])
        run(["git", "-C", str(dest), "remote", "add", "origin", url])
        run(["git", "-C", str(dest), "fetch", "--depth", str(depth), "origin", ref])
    run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"])


def kernel_env(clang_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{clang_dir / 'bin'}:{env.get('PATH', '')}"
    env.update(
        {
            "ARCH": "arm64",
            "CROSS_COMPILE": "aarch64-linux-gnu-",
            "CROSS_COMPILE_COMPAT": "arm-linux-gnueabi-",
            "CROSS_COMPILE_ARM32": "arm-linux-androideabi-",
            "CLANG_TRIPLE": "aarch64-linux-gnu-",
            "REAL_CC": str(clang_dir / "bin" / "clang"),
            "KCFLAGS": "-Wno-frame-larger-than",
            "LLVM": "1",
            "LLVM_IAS": "1",
            "LD": "ld.lld",
            "AR": "llvm-ar",
            "NM": "llvm-nm",
            "OBJCOPY": "llvm-objcopy",
            "OBJDUMP": "llvm-objdump",
            "READELF": "llvm-readelf",
            "OBJSIZE": "llvm-size",
            "STRIP": "llvm-strip",
            "HOSTCC": "clang",
            "HOSTAR": "llvm-ar",
            "HOSTLD": "ld.lld",
            "HOSTLDFLAGS": "-fuse-ld=lld",
            "LC_ALL": "C",
        }
    )
    return env


def prepare_minimal_kernel(kernel_src: Path, out_dir: Path, entry: dict, env: dict, jobs: int) -> None:
    release = entry["kernel_release"].strip()
    if "-" not in release:
        raise RuntimeError(f"kernel release lacks commit suffix: {release}")
    target_base = release.split("-", 1)[0]
    makefile = kernel_src / "Makefile"
    version_parts = target_base.split(".")
    if len(version_parts) >= 3:
        text = makefile.read_text()
        wanted = {
            "VERSION": version_parts[0],
            "PATCHLEVEL": version_parts[1],
            "SUBLEVEL": version_parts[2],
        }
        changed = False
        for key, value in wanted.items():
            new_text = re.sub(
                rf"(?m)^{key}\s*=.*$", f"{key} = {value}", text, count=1
            )
            if new_text != text:
                text = new_text
                changed = True
        if changed:
            print(f"[*] overriding kernel Makefile version to {target_base} for fallback headers")
            makefile.write_text(text)
    suffix = release[release.index("-") :]
    (kernel_src / ".scmversion").write_text(suffix)

    anorak = kernel_src / "arch/arm64/configs/vendor/oculus_anorak_defconfig"
    eureka = kernel_src / "arch/arm64/configs/vendor/oculus_eureka_defconfig"
    if not anorak.is_file() or not eureka.is_file():
        raise RuntimeError(f"missing oculus defconfigs in kernel source: {anorak}, {eureka}")
    out_dir.mkdir(parents=True, exist_ok=True)
    run(
        [
            "bash",
            "scripts/kconfig/merge_config.sh",
            "-O",
            str(out_dir.resolve()),
            "-m",
            str(anorak),
            str(eureka),
        ],
        cwd=kernel_src,
        env=env,
    )
    shutil.copy2(out_dir / ".config", kernel_src / "arch/arm64/configs/eureka_defconfig")
    run(
        ["make", f"O={out_dir}", "eureka_defconfig"],
        cwd=kernel_src,
        env=env,
        timeout=300,
    )
    run(
        [
            "scripts/config",
            "--file",
            str(out_dir / ".config"),
            "-d",
            "DEBUG_INFO",
            "-d",
            "DEBUG_INFO_DWARF4",
            "-d",
            "DEBUG_INFO_BTF",
        ],
        cwd=kernel_src,
        env=env,
    )
    run(["make", f"O={out_dir}", "olddefconfig"], cwd=kernel_src, env=env, timeout=300)
    run(
        ["make", f"O={out_dir}", f"-j{jobs}", "modules_prepare"],
        cwd=kernel_src,
        env=env,
        timeout=600,
    )
    genheaders = out_dir / "scripts/selinux/genheaders/genheaders"
    if not genheaders.is_file():
        raise RuntimeError("modules_prepare did not build genheaders")
    selinux_out = out_dir / "security/selinux"
    selinux_out.mkdir(parents=True, exist_ok=True)
    run(
        [
            str(genheaders.resolve()),
            str((selinux_out / "flask.h").resolve()),
            str((selinux_out / "av_permissions.h").resolve()),
        ],
        cwd=kernel_src,
        env=env,
    )
    actual_release = (out_dir / "include/config/kernel.release").read_text().strip()
    if actual_release != release:
        raise RuntimeError(f"kernel release mismatch: got {actual_release}, expected {release}")


def write_module_symvers(group_table: Path, out_dir: Path) -> dict[str, int]:
    crc_map: dict[str, int] = {}
    lines = group_table.read_text().splitlines()
    if not lines:
        raise RuntimeError(f"empty CRC table: {group_table}")
    for line in lines[1:]:
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        name, crc = parts[0], int(parts[1], 16)
        crc_map[name] = crc
    with (out_dir / "Module.symvers").open("w") as f:
        for name in sorted(crc_map):
            f.write(f"0x{crc_map[name]:08x}\t{name}\tvmlinux\tEXPORT_SYMBOL_GPL\t\n")
    return crc_map


def read_versions(ko: Path) -> dict[str, int]:
    with ko.open("rb") as f:
        elf = ELFFile(f)
        sec = elf.get_section_by_name("__versions")
        if sec is None:
            return {}
        data = sec.data()
    result = {}
    for i in range(0, len(data), 64):
        entry = data[i : i + 64]
        if len(entry) < 64:
            break
        crc = struct.unpack("<Q", entry[:8])[0] & 0xFFFFFFFF
        name = entry[8:].split(b"\0", 1)[0].decode("utf-8", "replace")
        result[name] = crc
    return result


def read_vermagic(ko: Path) -> str:
    with ko.open("rb") as f:
        elf = ELFFile(f)
        sec = elf.get_section_by_name(".modinfo")
        if sec is None:
            return ""
        data = sec.data()
    for item in data.split(b"\0"):
        if item.startswith(b"vermagic="):
            return item[len(b"vermagic=") :].decode("utf-8", "replace")
    return ""


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser()
    ap.add_argument("--meta", required=True)
    ap.add_argument("--crc", required=True)
    ap.add_argument("--clang-dir", required=True)
    ap.add_argument("--out-dir", default="dist")
    ap.add_argument("--work-dir", default="work")
    ap.add_argument("--kernel-url", default=OCULUS_KERNEL_URL)
    ap.add_argument("--kernel-src", default=None)
    ap.add_argument("--kernelsu-src", default=None)
    ap.add_argument("--root", default=str(root))
    args = ap.parse_args()

    root_dir = Path(args.root)
    meta = json.loads(Path(args.meta).read_text())
    entries = [e for e in meta["entries"] if e["crc"] == args.crc]
    if not entries:
        raise SystemExit(f"CRC not found in plan metadata: {args.crc}")
    entry = entries[0]
    clang_dir = Path(args.clang_dir).resolve()
    out_root = Path(args.out_dir).resolve()
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)
    out_root.mkdir(parents=True, exist_ok=True)

    kernel_src = Path(args.kernel_src).resolve() if args.kernel_src else work_dir / "kernel-src"
    if not args.kernel_src:
        fetch_commit(args.kernel_url, entry["kernel_commit"], kernel_src, depth=1)

    env = kernel_env(clang_dir)
    out_tree = work_dir / "kernel-out"
    if out_tree.exists():
        shutil.rmtree(out_tree)
    prepare_minimal_kernel(kernel_src, out_tree, entry, env, os.cpu_count() or 4)

    group_table = root_dir / entry["crc_table"]
    crc_map = write_module_symvers(group_table, out_tree)

    ksu_src = Path(args.kernelsu_src).resolve() if args.kernelsu_src else work_dir / "kernelsu"
    if not args.kernelsu_src:
        fetch_commit(meta["kernelsu_repo"], meta["kernelsu_tag"], ksu_src, depth=1)

    mdir = ksu_src / "kernel"
    for p in list(mdir.glob("*.o")) + list(mdir.glob("*.ko")) + list(mdir.glob("*.mod*")):
        p.unlink(missing_ok=True)
    run(
        [
            "make",
            "-C",
            str(out_tree),
            f"M={mdir}",
            "modules",
            "CONFIG_KSU=m",
            "KBUILD_MODPOST_WARN=1",
            f"-j{os.cpu_count() or 4}",
        ],
        cwd=mdir,
        env=env,
        timeout=900,
    )
    built = mdir / "kernelsu.ko"
    if not built.is_file():
        raise RuntimeError("kernelsu.ko was not generated")
    run([str(clang_dir / "bin" / "llvm-strip"), "-d", str(built)], env=env)

    vermagic = read_vermagic(built)
    if not vermagic.startswith(entry["kernel_release"] + " "):
        raise RuntimeError(
            f"vermagic mismatch: got {vermagic!r}, expected release {entry['kernel_release']!r}"
        )
    versions = read_versions(built)
    mismatches = []
    for name, crc in versions.items():
        expected = crc_map.get(name)
        if expected is None:
            mismatches.append(f"{name}: missing in group table")
        elif expected != crc:
            mismatches.append(f"{name}: {expected:#x} != {crc:#x}")
    if "module_layout" not in versions:
        mismatches.append("module_layout missing from __versions")
    if mismatches:
        raise RuntimeError("module CRC validation failed: " + "; ".join(mismatches[:10]))

    dest = out_root / f"{args.crc}.ko"
    shutil.copy2(built, dest)
    print(
        f"[+] built {dest.name} vermagic={vermagic} "
        f"versions={len(versions)} crc_table={len(crc_map)} "
        f"source_mode={entry.get('source_mode', '')}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
