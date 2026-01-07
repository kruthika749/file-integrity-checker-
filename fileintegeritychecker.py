#!/usr/bin/env python3
"""
file_integrity_checker.py

Usage examples:
  # Create a manifest for a directory (recursively) using sha256 and md5:
  python file_integrity_checker.py create -d /path/to/dir -m manifest.json -a sha256 md5

  # Verify files against an existing manifest:
  python file_integrity_checker.py verify -m manifest.json -d /path/to/dir

  # Create manifest for a single file:
  python file_integrity_checker.py create -f /path/to/file -m file_manifest.json

  # Verify and update manifest with new/changed files:
  python file_integrity_checker.py verify -m manifest.json -d /path/to/dir --update
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, List, Optional, Tuple

CHUNK_SIZE = 1024 * 1024  # 1 MiB


def compute_hashes(file_path: Path, algos: List[str]) -> Dict[str, str]:
    """Compute the specified hashes for a file, returning a dict algo -> hex digest."""
    hashers = {algo: hashlib.new(algo) for algo in algos}
    with file_path.open("rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            for h in hashers.values():
                h.update(chunk)
    return {algo: h.hexdigest() for algo, h in hashers.items()}


def scan_paths(
    root: Optional[Path] = None,
    single_file: Optional[Path] = None,
    recursive: bool = True,
    exclude: Optional[List[str]] = None,
) -> List[Path]:
    """Return a list of file Paths to process."""
    exclude = exclude or []
    if single_file:
        return [single_file]
    files = []
    root = root or Path(".")
    if recursive:
        for p in root.rglob("*"):
            if p.is_file():
                if any(p.match(pattern) for pattern in exclude):
                    continue
                files.append(p)
    else:
        for p in root.iterdir():
            if p.is_file() and not any(p.match(pattern) for pattern in exclude):
                files.append(p)
    files.sort()
    return files


def create_manifest(
    target_paths: List[Path],
    base_dir: Path,
    algos: List[str],
) -> Dict[str, dict]:
    """Return a manifest dictionary mapping relative paths to metadata/hashes."""
    manifest = {
        "manifest_version": 1,
        "hash_algorithms": algos,
        "base_dir": str(base_dir),
        "files": {},
    }
    for p in target_paths:
        rel = str(p.relative_to(base_dir))
        try:
            stats = p.stat()
            hashes = compute_hashes(p, algos)
            manifest["files"][rel] = {
                "size": stats.st_size,
                "mtime": int(stats.st_mtime),
                "hashes": hashes,
            }
            print(f"Hashed: {rel}")
        except Exception as e:
            print(f"ERROR hashing {rel}: {e}")
    return manifest


def save_manifest(manifest: Dict, manifest_path: Path):
    with manifest_path.open("w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)
    print(f"Manifest saved to {manifest_path}")


def load_manifest(manifest_path: Path) -> Dict:
    with manifest_path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def verify_manifest(
    manifest: Dict,
    base_dir: Path,
    update: bool = False,
) -> Tuple[int, Dict[str, dict]]:
    """Verify files in base_dir against manifest. Returns (exit_code, report_dict)."""
    algos = manifest.get("hash_algorithms", ["sha256"])
    files_meta = manifest.get("files", {})
    report = {}
    exit_code = 0

    # Build set of reported files
    manifest_files = set(files_meta.keys())

    # Walk current files
    current_files = []
    for rel in sorted(manifest_files):
        current_files.append(Path(base_dir) / rel)

    # Check each file in manifest
    for rel, meta in files_meta.items():
        p = Path(base_dir) / rel
        if not p.exists():
            report[rel] = {"status": "MISSING", "expected": meta}
            print(f"MISSING: {rel}")
            exit_code = max(exit_code, 2)
            continue
        try:
            size = p.stat().st_size
        except Exception as e:
            report[rel] = {"status": "ERROR", "error": str(e)}
            exit_code = max(exit_code, 2)
            continue

        # Quick size check to short-circuit hashing
        if size != meta.get("size"):
            # compute hashes to be sure
            hashes = compute_hashes(p, algos)
            if any(hashes.get(a) != meta["hashes"].get(a) for a in algos):
                report[rel] = {"status": "MODIFIED", "expected": meta, "actual": {"size": size, "hashes": hashes}}
                print(f"MODIFIED: {rel}")
                exit_code = max(exit_code, 2)
            else:
                report[rel] = {"status": "OK (size changed)", "expected": meta, "actual": {"size": size}}
                print(f"OK (size changed): {rel}")
        else:
            # sizes match, verify hashes
            hashes = compute_hashes(p, algos)
            if all(hashes.get(a) == meta["hashes"].get(a) for a in algos):
                report[rel] = {"status": "OK", "expected": meta}
                print(f"OK: {rel}")
            else:
                report[rel] = {"status": "MODIFIED", "expected": meta, "actual": {"size": size, "hashes": hashes}}
                print(f"MODIFIED: {rel}")
                exit_code = max(exit_code, 2)

    # Find new files not in manifest (only if scanning base dir)
    # Walk filesystem and list extras (non-exhaustive; this checks files under base_dir)
    extras = []
    for p in Path(base_dir).rglob("*"):
        if p.is_file():
            rel = str(p.relative_to(base_dir))
            if rel not in manifest_files:
                extras.append(rel)
    for rel in sorted(extras):
        report[rel] = {"status": "NEW", "actual": {}}
        print(f"NEW: {rel}")

    # Optionally update manifest with NEW files or replace modified entries
    if update:
        print("Updating manifest with current file states...")
        for rel, info in list(report.items()):
            p = Path(base_dir) / rel
            if info["status"] in ("NEW", "MODIFIED", "OK (size changed)"):
                try:
                    stats = p.stat()
                    hashes = compute_hashes(p, algos)
                    manifest["files"][rel] = {
                        "size": stats.st_size,
                        "mtime": int(stats.st_mtime),
                        "hashes": hashes,
                    }
                except Exception as e:
                    print(f"Could not update {rel}: {e}")
        # Remove missing entries if update set to remove missing? (we keep missing by default)
        exit_code = 0  # after update we consider it success
    return exit_code, report


def parse_args():
    parser = argparse.ArgumentParser(description="File Integrity Checker (manifest create & verify)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    # Create
    p_create = sub.add_parser("create", help="Create a manifest for files")
    group = p_create.add_mutually_exclusive_group(required=True)
    group.add_argument("-d", "--directory", type=Path, help="Directory to scan (use with -r)")
    group.add_argument("-f", "--file", type=Path, help="Single file to hash")
    p_create.add_argument("-r", "--recursive", action="store_true", help="Recursively scan directory")
    p_create.add_argument("-a", "--algos", nargs="+", default=["sha256"], help="Hash algorithms (sha256, md5, sha1, etc.)")
    p_create.add_argument("-m", "--manifest", type=Path, required=True, help="Manifest path (output)")
    p_create.add_argument("--exclude", nargs="*", default=[], help="Glob patterns to exclude")

    # Verify
    p_verify = sub.add_parser("verify", help="Verify files against a manifest")
    p_verify.add_argument("-m", "--manifest", type=Path, required=True, help="Manifest path (input)")
    p_verify.add_argument("-d", "--directory", type=Path, help="Base directory to verify (optional, defaults to manifest base_dir)")
    p_verify.add_argument("--update", action="store_true", help="Update manifest with current file states for NEW/MODIFIED files")
    p_verify.add_argument("--save-updated-manifest", type=Path, help="Path to save updated manifest (if --update)")

    return parser.parse_args()


def main():
    args = parse_args()
    if args.cmd == "create":
        base = args.directory if args.directory else (args.file.parent if args.file else Path("."))
        targets = scan_paths(root=args.directory, single_file=args.file, recursive=args.recursive, exclude=args.exclude)
        manifest = create_manifest(targets, base_dir=base.resolve(), algos=args.algos)
        save_manifest(manifest, args.manifest)
    elif args.cmd == "verify":
        manifest = load_manifest(args.manifest)
        base_dir = args.directory if args.directory else Path(manifest.get("base_dir", "."))
        exit_code, report = verify_manifest(manifest, base_dir=base_dir, update=args.update)
        # If update requested and saved
        if args.update:
            out_path = args.save_updated_manifest if args.save_updated_manifest else args.manifest
            save_manifest(manifest, out_path)
        # Summarize
        counts = {}
        for rel, info in report.items():
            counts[info["status"]] = counts.get(info["status"], 0) + 1
        print("\nSummary:")
        for status, cnt in counts.items():
            print(f"  {status}: {cnt}")
        # Optionally print machine-readable report
        # print(json.dumps(report, indent=2))
        raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
