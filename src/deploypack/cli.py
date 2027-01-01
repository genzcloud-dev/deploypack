"""Local-only, conservative ZIP packaging. No network, builds or source changes."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import fnmatch
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import zipfile

from . import __version__

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache", ".npm", ".pnpm-store",
    ".next", ".nuxt", ".turbo", ".vite", ".idea", ".vscode", ".ssh", ".aws",
    ".kube", ".docker", ".terraform", ".vercel", ".netlify",
}
SKIP_NAMES = {
    ".git-credentials", ".npmrc", ".pypirc", ".netrc", ".ds_store", "thumbs.db",
    "credentials.json", "service-account.json", "id_rsa", "id_ed25519",
    "id_dsa", "id_ecdsa", "secrets.json", "secrets.yaml", "secrets.yml",
}
SKIP_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".zip", ".tar", ".tar.gz", ".tgz", ".7z", ".rar", ".log")
SOURCE_OUTPUTS = {"dist", "build", "out", "coverage"}
MAX_SAMPLE = 1024 * 1024
SECRET_MARKERS = [
    re.compile(rb"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|AKIA[A-Z0-9]{16})\b"),
    re.compile(rb"\b(?:sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{20,})\b"),
]

class PackError(Exception):
    pass

@dataclass(frozen=True)
class Entry:
    path: str
    size: int

@dataclass
class Inventory:
    root: Path
    entries: list[Entry]
    excluded: dict[str, int]
    suspicious: list[str]
    warnings: list[str]

    def report(self):
        return {
            "files": len(self.entries),
            "uncompressed_bytes": sum(e.size for e in self.entries),
            "largest": [{"path": e.path, "bytes": e.size} for e in sorted(self.entries, key=lambda e: (-e.size, e.path))[:5]],
            "excluded": self.excluded,
            "possible_secret_files": self.suspicious,
            "warnings": self.warnings,
        }

def excluded_reason(rel: str, is_dir: bool, mode: str, patterns: list[str]) -> str | None:
    parts = rel.split("/")
    name = parts[-1].lower()
    if any(fnmatch.fnmatchcase(rel, p) or fnmatch.fnmatchcase(parts[-1], p) for p in patterns):
        return "custom"
    if any(p.lower() in SKIP_DIRS for p in parts):
        return "dependencies, caches or private directories"
    if mode == "source" and is_dir and len(parts) == 1 and name in SOURCE_OUTPUTS:
        return "generated build output"
    if name == ".env" or name.startswith(".env.") or name.endswith(".env") or name in SKIP_NAMES:
        return "local configuration or credentials"
    if not is_dir and name.endswith(SKIP_SUFFIXES):
        return "archives, logs or key files"
    return None

def safe_open(root: Path, rel: str, expected_size: int | None = None):
    path = root
    for part in rel.split("/"):
        path = path / part
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
            raise PackError(f"Path changed or is a link: {rel}")
    if not stat.S_ISREG(info.st_mode):
        raise PackError(f"Not a regular file: {rel}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino):
            raise PackError(f"File changed while scanning: {rel}")
        if expected_size is not None and opened.st_size != expected_size:
            raise PackError(f"File size changed; rerun scan: {rel}")
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise

def has_marker(sample: bytes) -> bool:
    return any(marker.search(sample) for marker in SECRET_MARKERS)

def portable_component(name: str) -> bool:
    upper = name.split(".", 1)[0].upper()
    return (not name.endswith((".", " ")) and not any(c in name for c in '<>:"\\|?*')
            and not any(ord(c) < 32 for c in name)
            and upper not in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1,10)), *(f"LPT{i}" for i in range(1,10))})

def collect(path: Path, mode: str, patterns: list[str], output: Path | None = None) -> Inventory:
    root = path.resolve(strict=True)
    if not root.is_dir():
        raise PackError("Project path must be a directory.")
    inv = Inventory(root, [], {}, [], [])
    seen = set()
    def skip(reason):
        inv.excluded[reason] = inv.excluded.get(reason, 0) + 1
    def visit(directory: Path, parts: list[str]):
        with os.scandir(directory) as scanned:
            children = sorted(scanned, key=lambda item: item.name)
        for child in children:
            rel = "/".join([*parts, child.name])
            info = child.stat(follow_symlinks=False)
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0):
                skip("symlinks or reparse points")
                continue
            is_dir = stat.S_ISDIR(info.st_mode)
            reason = excluded_reason(rel, is_dir, mode, patterns)
            if reason:
                skip(reason)
                continue
            if not portable_component(child.name):
                raise PackError(f"Non-portable filename: {rel}")
            key = rel.casefold()
            if key in seen:
                raise PackError(f"Case-insensitive path collision: {rel}")
            seen.add(key)
            if is_dir:
                visit(Path(child.path), [*parts, child.name])
            elif stat.S_ISREG(info.st_mode):
                if output is not None and Path(child.path) == output:
                    skip("output file")
                    continue
                with safe_open(root, rel, info.st_size) as stream:
                    if has_marker(stream.read(MAX_SAMPLE)):
                        inv.suspicious.append(rel)
                inv.entries.append(Entry(rel, info.st_size))
            else:
                skip("special files")
    visit(root, [])
    inv.entries.sort(key=lambda entry: entry.path)
    if not inv.entries:
        inv.warnings.append("No files selected.")
    if mode == "static" and not any(entry.path == "index.html" for entry in inv.entries):
        inv.warnings.append("No index.html at archive root; choose the correct static publish directory.")
    if mode == "source" and (root / "package.json").is_file() and not any(e.path in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"} for e in inv.entries):
        inv.warnings.append("No JavaScript lockfile selected; reproducible installs may be harder.")
    return inv

def publish_no_overwrite(tmp: Path, output: Path):
    # Exclusive creation is portable and never truncates a pre-existing file.
    created = False
    try:
        with output.open("xb") as destination:
            created = True
            with tmp.open("rb") as source:
                shutil.copyfileobj(source, destination)
    except BaseException:
        if created:
            output.unlink(missing_ok=True)
        raise

def pack(inv: Inventory, output: Path, max_mb: float | None):
    if not inv.entries:
        raise PackError("No files to package.")
    if inv.suspicious:
        raise PackError("Possible credentials found. Review the reported files before packing.")
    if output.exists() or output.is_symlink():
        raise PackError("Output already exists; select a new filename.")
    if not output.parent.is_dir():
        raise PackError("Output directory does not exist.")
    with tempfile.TemporaryDirectory(prefix="deploypack-", dir=output.parent) as temp:
        tmp = Path(temp) / "archive.zip"
        with zipfile.ZipFile(tmp, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
            for entry in inv.entries:
                info = zipfile.ZipInfo(entry.path, (1980, 1, 1, 0, 0, 0))
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                info.file_size = entry.size
                with safe_open(inv.root, entry.path, entry.size) as stream:
                    sample = stream.read(MAX_SAMPLE)
                    if has_marker(sample):
                        raise PackError(f"Possible credentials found: {entry.path}")
                    with archive.open(info, "w", force_zip64=entry.size >= 2**31) as out:
                        out.write(sample)
                        remaining = entry.size - len(sample)
                        while remaining:
                            chunk = stream.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise PackError(f"File changed while packing: {entry.path}")
                            out.write(chunk)
                            remaining -= len(chunk)
                        if stream.read(1):
                            raise PackError(f"File changed while packing: {entry.path}")
        size = tmp.stat().st_size
        if max_mb is not None and size > max_mb * 1_000_000:
            raise PackError(f"ZIP is {size:,} bytes, exceeding {max_mb:g} MB; no output written.")
        with zipfile.ZipFile(tmp) as archive:
            if archive.testzip() is not None:
                raise PackError("Generated archive failed integrity verification.")
        publish_no_overwrite(tmp, output)
    return size

def positive(value):
    import math
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a finite positive number")
    return number

def parser():
    p = argparse.ArgumentParser(prog="deploypack", description="Create clean, portable deployment ZIPs locally.")
    p.add_argument("--version", action="version", version=f"DeployPack {__version__}")
    sub = p.add_subparsers(dest="command", required=True)
    for name, help_text in (("scan", "Preview selected files and risks"), ("pack", "Create a ZIP without changing sources")):
        cmd = sub.add_parser(name, help=help_text)
        cmd.add_argument("path", nargs="?", default=".", help="Project root or static publish directory")
        cmd.add_argument("--mode", choices=("source", "static"), default="source")
        cmd.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Additional relative path or name glob; repeatable")
        cmd.add_argument("--json", action="store_true", help="Machine-readable output")
        if name == "pack":
            cmd.add_argument("-o", "--output", type=Path, default=Path("deploypack.zip"))
            cmd.add_argument("--max-mb", type=positive, help="Maximum compressed ZIP size in decimal MB")
    return p

def display(report):
    print(f"DeployPack {__version__}")
    print(f"  Files: {report['files']}  |  Uncompressed: {report['uncompressed_bytes']:,} bytes")
    for item in report["largest"]:
        print(f"  {item['bytes']:>12,}  {item['path']}")
    for reason, count in sorted(report["excluded"].items()):
        print(f"  Skipped {count}: {reason}")
    for name in report["possible_secret_files"]:
        print(f"  BLOCK: possible credential marker in {name}")
    for warning in report["warnings"]:
        print(f"  WARN: {warning}")
    if "archive_bytes" in report:
        print(f"  ZIP ready: {report['output']} ({report['archive_bytes']:,} bytes)")
    elif not report["possible_secret_files"] and report["files"]:
        print("  Scan completed; this is not a guarantee that files are secret-free.")

def main(argv=None):
    args = parser().parse_args(argv)
    report = None
    try:
        output = None
        if args.command == "pack":
            output = args.output.parent.resolve(strict=True) / args.output.name
            if output.suffix.lower() != ".zip":
                raise PackError("Output must end in .zip")
        inv = collect(Path(args.path), args.mode, args.exclude, output)
        report = inv.report()
        if args.command == "pack":
            report["archive_bytes"] = pack(inv, output, args.max_mb)
            report["output"] = str(output)
        report["ok"] = bool(inv.entries and not inv.suspicious)
        if args.json:
            print(json.dumps(report, ensure_ascii=False))
        else:
            display(report)
        return 0 if report["ok"] else 2
    except (PackError, OSError, ValueError, zipfile.BadZipFile) as exc:
        if args.json:
            print(json.dumps({**(report or {}), "ok": False, "error": str(exc)}, ensure_ascii=False))
        else:
            if report is not None:
                display(report)
            print(f"DeployPack: {exc}", file=sys.stderr)
        return 2
