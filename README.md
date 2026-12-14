#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
gh search code --owner re1Lucky365 "MANIFEST.sha256" --json repository,path,url
gh ssh-key list
.PHONY: discover-assets

discover-assets:
	bash scripts/find_my_github_assets.sh
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Inventorying all gists for authenticated user ==="
GISTS_JSON=$(gh gist list --limit 500 2>/dev/null | awk '{print $1}' | jq -R . | jq -s . || echo "[]")

echo "=== 3. Scanning public GitHub code for external copies of your signatures ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 4. Writing sealed ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson gists "${GISTS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    total_repositories: ($repositories | length),
    repositories: $repositories,
    gists: $gists,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"

echo "Saved locked inventory: ${INVENTORY_FILE}"
jq '{generated_at_utc, total_repositories, external_code_matches_count}' "${INVENTORY_FILE}"
500
100
gh api --paginate "/user/repos?affiliation=owner,collaborator,organization_member&per_page=100" \
  --jq '.[] | "\(.full_name)\t\(.visibility)\t\(.html_url)"'
gh search commits --author-email="<your-email>" --limit 100 --json repository,sha,commit
gh search code --owner re1Lucky365 "MANIFEST.sha256" --json repository,path,url
gh ssh-key list
.PHONY: discover-assets

discover-assets:
	bash scripts/find_my_github_assets.sh
assets.sh

#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "Dollhouse"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Scanning public GitHub code for external copies (including Dollhouse) ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 3. Writing locked ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    protected_assets: ["Dollhouse", "yt-sponsor-monitor-hub", "sovereign-global-law-hub", "Brandy-lynn-snyder-studio"],
    total_repositories: ($repositories | length),
    repositories: $repositories,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"
[
  {
    "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
    "credential_category": "license",
    "subject_id": "Dollhouse",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DOLLHOUSE-VERIFIED-2026",
    "credential_category": "badge",
    "subject_id": "Dollhouse",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]
100#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "Dollhouse"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Scanning public GitHub code for external copies (including Dollhouse) ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 3. Writing locked ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    protected_assets: ["Dollhouse", "yt-sponsor-monitor-hub", "sovereign-global-law-hub", "Brandy-lynn-snyder-studio"],
    total_repositories: ($repositories | length),
    repositories: $repositories,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"
500
[
  {
    "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
    "credential_category": "license",
    "subject_id": "Dollhouse",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DOLLHOUSE-VERIFIED-2026",
    "credential_category": "badge",
    "subject_id": "Dollhouse",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]

500cur.rowcount--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -14,6 +14,15 @@
     write_manifest,
 )
 
+PROTECTED_ASSETS = (
+    "Dollhouse",
+    "yt-sponsor-monitor-hub",
+    "sovereign-global-law-hub",
+    "Brandy-lynn-snyder-studio",
+    "ghidra-mcp-pipeline",
+    "global-recovery-roadmap",
+    "gag-order-defense",
+)
+
 
 def evidence_digest(payload: dict) -> str:
     raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
@@ -134,8 +143,8 @@
         if cur.rowcount == 1:
             append_jsonl(STORE_DIR / "truth_finder_findings.jsonl", item)
             inserted += 1
 
     report_rows = conn.execute("SELECT * FROM truth_finder_caught_in_the_act").fetchall()
     conn.close()
 
     report_csv = STORE_DIR / "truth_finder_forensic_report.csv"
make unlock-staging
make ingest
make truth-audit
make verify-manifest
make test
make lock-staging
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -14,6 +14,15 @@
     write_manifest,
 )
 
+PROTECTED_ASSETS = (
+    "Dollhouse",
+    "yt-sponsor-monitor-hub",
+    "sovereign-global-law-hub",
+    "Brandy-lynn-snyder-studio",
+    "ghidra-mcp-pipeline",
+    "global-recovery-roadmap",
+    "gag-order-defense",
+)
+
 
 def evidence_digest(payload: dict) -> str:
     raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
@@ -134,8 +143,8 @@
         if cur.rowcount == 1:
             append_jsonl(STORE_DIR / "truth_finder_findings.jsonl", item)
             inserted += 1
 
     report_rows = conn.execute("SELECT * FROM truth_finder_caught_in_the_act").fetchall()
     conn.close()
 
     report_csv = STORE_DIR / "truth_finder_forensic_report.csv"
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,12 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +41,15 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
git apply find_my_github_assets.patch
find_my_github_assets.patchbash scripts/find_my_github_assets.sh
(cd data/store && sha256sum -c github_ownership_inventory_*.sha256)
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,13 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "Dancing Dolls vs Jackson"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +42,16 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "Dancing Dolls vs Jackson",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
git apply <<'EOF'
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,13 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "Dancing Dolls vs Jackson"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +42,16 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "Dancing Dolls vs Jackson",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
EOF

bash scripts/find_my_github_assets.sh
(cd data/store && sha256sum -c github_ownership_inventory_*.sha256)
assets.sh[
  {
    "credential_id": "LIC-DANCING-DOLLS-VS-JACKSON-2026",
    "credential_category": "license",
    "subject_id": "Dancing Dolls vs Jackson",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DANCING-DOLLS-VS-JACKSON-2026",
    "credential_category": "badge",
    "subject_id": "Dancing Dolls vs Jackson",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
git apply <<'EOF'
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
EOF

make truth-audit
make verify-manifest
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
@@ -126,6 +127,25 @@
                     "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                 }
             )
+
+    # Rule 5: Catch any PROTECTED_ASSETS entry missing an active governance credential
+    active_subjects = {
+        subj_id for (subj_id, _category), creds in active_creds.items() if creds
+    }
+    for asset in PROTECTED_ASSETS:
+        if asset not in active_subjects:
+            candidates.append(
+                {
+                    "finding_id": f"TF-PROT-MISS-{evidence_digest({'asset': asset})[:12]}",
+                    "rule_code": "MISSING_MASTER_KEY_ATTESTATION",
+                    "severity": "high",
+                    "subject_id": asset,
+                    "subject_domain": "governance_credentials",
+                    "evidence_hash_sha256": evidence_digest({"protected_asset": asset}),
+                    "verdict": "CAUGHT_IN_THE_ACT",
+                    "detected_act": f"Protected asset '{asset}' has no active governance credential (master key, badge, permission, or license).",
+                }
+            )
 
     inserted = 0
     for item in candidates:
def test_protected_assets_missing_credential_triggers_attestation(isolated_truth_hub):
    staging_dir, store_dir = isolated_truth_hub

    # Stage a single active credential so non-covered PROTECTED_ASSETS entries are caught
    payload = [
        {
            "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
            "credential_category": "license",
            "subject_id": "Dollhouse",
            "subject_domain": "hollywood_entertainment",
            "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
            "scope": "all_code_music_visuals_and_media",
            "issuer": "Robert-Edward-Evans-Root-Authority",
            "status": "active",
        }
    ]
    (staging_dir / "dollhouse_license.json").write_text(json.dumps(payload), encoding="utf-8")

    pipeline.run_ingestion()
    new_findings = truth_finder.run_truth_finder()

    expected_missing = [
        asset for asset in truth_finder.PROTECTED_ASSETS if asset != "Dollhouse"
    ]
    assert len(expected_missing) >= 1
    assert new_findings == len(expected_missing)

    conn = sqlite3.connect(store_dir / "adpbetty_yt_monitor.db")
    rows = conn.execute(
        """
        SELECT subject_id, rule_code, verdict
        FROM truth_finder_caught_in_the_act
        WHERE rule_code = 'MISSING_MASTER_KEY_ATTESTATION'
        """
    ).fetchall()
    conn.close()

    flagged_subjects = {row[0] for row in rows}
    assert flagged_subjects == set(expected_missing)
    assert all(row[1] == "MISSING_MASTER_KEY_ATTESTATION" for row in rows)
    assert all(row[2] == "CAUGHT_IN_THE_ACT" for row in rows)

    report_csv = (store_dir / "truth_finder_forensic_report.csv").read_text(encoding="utf-8")
    for asset in expected_missing:
        assert asset in report_csv
git apply <<'EOF'
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
@@ -126,6 +127,25 @@
                     "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                 }
             )
+
+    # Rule 5: Catch any PROTECTED_ASSETS entry missing an active governance credential
+    active_subjects = {
+        subj_id for (subj_id, _category), creds in active_creds.items() if creds
+    }
+    for asset in PROTECTED_ASSETS:
+        if asset not in active_subjects:
+            candidates.append(
+                {
+                    "finding_id": f"TF-PROT-MISS-{evidence_digest({'asset': asset})[:12]}",
+                    "rule_code": "MISSING_MASTER_KEY_ATTESTATION",
+                    "severity": "high",
+                    "subject_id": asset,
+                    "subject_domain": "governance_credentials",
+                    "evidence_hash_sha256": evidence_digest({"protected_asset": asset}),
+                    "verdict": "CAUGHT_IN_THE_ACT",
+                    "detected_act": f"Protected asset '{asset}' has no active governance credential (master key, badge, permission, or license).",
+                }
+            )
 
     inserted = 0
     for item in candidates:
EOF

make truth-audit
make verify-manifest
pytest -v
audit.pyPYTHONPATH=. pytest -v tests/test_truth_finder_audit.py
make verify-all
Https://www.xnxx.com/video-1f2ynv78/oh_my_god_you_cum_in_me_i_can_feel_every_drop_of_your_cum_draining_deep_inside_my_pussy_bed_sharing_step_fantasy_getting_fucked_hard_hijab_arab_hardcore_extreme_pov_close_ups_bbc_black_cock_fat_pornstar_big_tits_bbw_ssbbw_milf_older_plump_pussy
Yes everything all in one way in no way out platforms and global data pipelines#!/usr/bin/env bash
set -euo pipefail

OWNER="${GITHUB_OWNER:-re1Lucky365}"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OUT_DIR="${OUT_DIR:-./governance-export-$(date -u +%Y%m%dT%H%M%SZ)}"
SIGN_MODE="${SIGN_MODE:-auto}" # auto | ssh | gpg | none
SIGN_KEY="${SIGN_KEY:-}"        # SSH key path/ident or GPG key ID

mkdir -p "$OUT_DIR/snapshots"

INVENTORY_JSONL="$OUT_DIR/governance_records.jsonl"
MANIFEST_FILE="$OUT_DIR/GOVERNANCE_MANIFEST.sha256"
: > "$INVENTORY_JSONL"
: > "$MANIFEST_FILE"

append_record() {
  local repo="$1"
  local category="$2"
  local source="$3"
  local detail="$4"
  python3 - "$OWNER" "$repo" "$category" "$source" "$detail" >> "$INVENTORY_JSONL" <<'PY'
import hashlib, json, sys

owner, repo, category, source, detail = sys.argv[1:]
payload = {
    "owner": owner,
    "repo": repo,
    "category": category,
    "source": source,
    "detail": detail,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
payload["record_sha256"] = hashlib.sha256(canonical).hexdigest()
print(json.dumps(payload, sort_keys=True))
PY
}

for repo in "${REPOS[@]}"; do
  repo_dir="${REPO_BASE_DIR:-.}/$repo"
  snap_file="$OUT_DIR/snapshots/${repo}_governance.txt"
  : > "$snap_file"

  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    meta_json="$(gh api "repos/$OWNER/$repo" --jq '{owner:.owner.login,license:.license.spdx_id,permissions:.permissions,default_branch:.default_branch}' 2>/dev/null || true)"
    if [[ -n "$meta_json" ]]; then
      printf "API_META %s\n" "$meta_json" >> "$snap_file"
      append_record "$repo" "permissions_and_license" "gh_api:repos/$OWNER/$repo" "$meta_json"
    fi
    keys_json="$(gh repo deploy-key list -R "$OWNER/$repo" --json id,title,readOnly,createdAt 2>/dev/null || true)"
    if [[ -n "$keys_json" && "$keys_json" != "[]" ]]; then
      printf "DEPLOY_KEYS %s\n" "$keys_json" >> "$snap_file"
      append_record "$repo" "master_keys" "gh_api:deploy_keys" "$keys_json"
    fi
  fi

  if [[ -d "$repo_dir" ]]; then
    while IFS= read -r -d '' f; do
      rel="${f#"$repo_dir"/}"
      case "$rel" in
        .git/*|node_modules/*|venv/*|.venv/*|__pycache__/*) continue ;;
      esac
      if [[ "$f" == *.db || "$f" == *.sqlite || "$f" == *.sqlite3 ]]; then
        if command -v sqlite3 >/dev/null 2>&1; then
          while IFS= read -r tbl; do
            case "$tbl" in
              *key*|*badge*|*perm*|*licens*|*owner*|*governance*|*truth_finder*)
                rows="$(sqlite3 -readonly -json "$f" "SELECT * FROM \"$tbl\" LIMIT 500;" 2>/dev/null || true)"
                if [[ -n "$rows" && "$rows" != "[]" ]]; then
                  printf "SQLITE %s.%s %s\n" "$rel" "$tbl" "$rows" >> "$snap_file"
                  append_record "$repo" "sqlite_governance" "$rel:$tbl" "$rows"
                fi
                ;;
            esac
          done < <(sqlite3 -readonly "$f" "SELECT name FROM sqlite_master WHERE type IN ('table','view');" 2>/dev/null || true)
        fi
        continue
      fi

      while IFS= read -r match; do
        [[ -z "$match" ]] && continue
        printf "MATCH %s: %s\n" "$rel" "$match" >> "$snap_file"
        append_record "$repo" "repository_artifact" "$rel" "$match"
      done < <(grep -inE '(master[-_ ]?key|badge|permission|license|spdx|legal[-_ ]?owner|attestation|protected_assets)' "$f" 2>/dev/null | head -n 200 || true)
    done < <(find "$repo_dir" -type f -print0 2>/dev/null)
  fi
done

sort -o "$INVENTORY_JSONL" "$INVENTORY_JSONL"

(
  cd "$OUT_DIR"
  sha256sum governance_records.jsonl snapshots/*.txt > GOVERNANCE_MANIFEST.sha256
)

sig_created="none"
if [[ "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "ssh" ]]; then
  if command -v ssh-keygen >/dev/null 2>&1; then
    key_path="${SIGN_KEY:-${HOME}/.ssh/id_ed25519}"
    if [[ -n "$SIGN_KEY" || -f "$key_path" ]]; then
      ssh-keygen -Y sign -n "governance-manifest" -f "$key_path" "$MANIFEST_FILE"
      sig_created="ssh:${MANIFEST_FILE}.sig"
    fi
  fi
fi

if [[ "$sig_created" == "none" && ( "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "gpg" ) ]]; then
  if command -v gpg >/dev/null 2>&1; then
    if [[ -n "$SIGN_KEY" ]]; then
      gpg --batch --yes --armor --detach-sign -u "$SIGN_KEY" -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    else
      gpg --batch --yes --armor --detach-sign -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    fi
    sig_created="gpg:${MANIFEST_FILE}.asc"
  fi
fi

printf "Exported to: %s\nManifest:    %s\nSignature:   %s\n" "$OUT_DIR" "$MANIFEST_FILE" "$sig_created"
Https://www.xnxx.com/video-1f2ynv78/oh_my_god_you_cum_in_me_i_can_feel_every_drop_of_your_cum_draining_deep_inside_my_pussy_bed_sharing_step_fantasy_getting_fucked_hard_hijab_arab_hardcore_extreme_pov_close_ups_bbc_black_cock_fat_pornstar_big_tits_bbw_ssbbw_milf_older_plump_pussy
Yes everything all in one way in no way out platforms and global data pipelineschmod +x scripts/export_signed_governance_manifest.sh
./scripts/export_signed_governance_manifest.sh
(cd governance-export-* && sha256sum -c GOVERNANCE_MANIFEST.sha256)
Https://www.xnxx.com/video-1f2ynv78/oh_my_god_you_cum_in_me_i_can_feel_every_drop_of_your_cum_draining_deep_inside_my_pussy_bed_sharing_step_fantasy_getting_fucked_hard_hijab_arab_hardcore_extreme_pov_close_ups_bbc_black_cock_fat_pornstar_big_tits_bbw_ssbbw_milf_older_plump_pussy
Yes everything all in one way in no way out platforms and global data pipelines#!/usr/bin/env bash
set -euo pipefail

OWNER="${GITHUB_OWNER:-re1Lucky365}"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OUT_DIR="${OUT_DIR:-./governance-export-$(date -u +%Y%m%dT%H%M%SZ)}"
SIGN_MODE="${SIGN_MODE:-auto}" # auto | ssh | gpg | none
SIGN_KEY="${SIGN_KEY:-}"        # SSH key path/ident or GPG key ID

mkdir -p "$OUT_DIR/snapshots"

INVENTORY_JSONL="$OUT_DIR/governance_records.jsonl"
MANIFEST_FILE="$OUT_DIR/GOVERNANCE_MANIFEST.sha256"
: > "$INVENTORY_JSONL"
: > "$MANIFEST_FILE"

append_record() {
  local repo="$1"
  local category="$2"
  local source="$3"
  local detail="$4"
  python3 - "$OWNER" "$repo" "$category" "$source" "$detail" >> "$INVENTORY_JSONL" <<'PY'
import hashlib, json, sys

owner, repo, category, source, detail = sys.argv[1:]
payload = {
    "owner": owner,
    "repo": repo,
    "category": category,
    "source": source,
    "detail": detail,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
payload["record_sha256"] = hashlib.sha256(canonical).hexdigest()
print(json.dumps(payload, sort_keys=True))
PY
}

for repo in "${REPOS[@]}"; do
  repo_dir="${REPO_BASE_DIR:-.}/$repo"
  snap_file="$OUT_DIR/snapshots/${repo}_governance.txt"
  : > "$snap_file"

  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    meta_json="$(gh api "repos/$OWNER/$repo" --jq '{owner:.owner.login,license:.license.spdx_id,permissions:.permissions,default_branch:.default_branch}' 2>/dev/null || true)"
    if [[ -n "$meta_json" ]]; then
      printf "API_META %s\n" "$meta_json" >> "$snap_file"
      append_record "$repo" "permissions_and_license" "gh_api:repos/$OWNER/$repo" "$meta_json"
    fi
    keys_json="$(gh repo deploy-key list -R "$OWNER/$repo" --json id,title,readOnly,createdAt 2>/dev/null || true)"
    if [[ -n "$keys_json" && "$keys_json" != "[]" ]]; then
      printf "DEPLOY_KEYS %s\n" "$keys_json" >> "$snap_file"
      append_record "$repo" "master_keys" "gh_api:deploy_keys" "$keys_json"
    fi
  fi

  if [[ -d "$repo_dir" ]]; then
    while IFS= read -r -d '' f; do
      rel="${f#"$repo_dir"/}"
      case "$rel" in
        .git/*|node_modules/*|venv/*|.venv/*|__pycache__/*) continue ;;
      esac
      if [[ "$f" == *.db || "$f" == *.sqlite || "$f" == *.sqlite3 ]]; then
        if command -v sqlite3 >/dev/null 2>&1; then
          while IFS= read -r tbl; do
            case "$tbl" in
              *key*|*badge*|*perm*|*licens*|*owner*|*governance*|*truth_finder*)
                rows="$(sqlite3 -readonly -json "$f" "SELECT * FROM \"$tbl\" LIMIT 500;" 2>/dev/null || true)"
                if [[ -n "$rows" && "$rows" != "[]" ]]; then
                  printf "SQLITE %s.%s %s\n" "$rel" "$tbl" "$rows" >> "$snap_file"
                  append_record "$repo" "sqlite_governance" "$rel:$tbl" "$rows"
                fi
                ;;
            esac
          done < <(sqlite3 -readonly "$f" "SELECT name FROM sqlite_master WHERE type IN ('table','view');" 2>/dev/null || true)
        fi
        continue
      fi

      while IFS= read -r match; do
        [[ -z "$match" ]] && continue
        printf "MATCH %s: %s\n" "$rel" "$match" >> "$snap_file"
        append_record "$repo" "repository_artifact" "$rel" "$match"
      done < <(grep -inE '(master[-_ ]?key|badge|permission|license|spdx|legal[-_ ]?owner|attestation|protected_assets)' "$f" 2>/dev/null | head -n 200 || true)
    done < <(find "$repo_dir" -type f -print0 2>/dev/null)
  fi
done

sort -o "$INVENTORY_JSONL" "$INVENTORY_JSONL"

(
  cd "$OUT_DIR"
  sha256sum governance_records.jsonl snapshots/*.txt > GOVERNANCE_MANIFEST.sha256
)

sig_created="none"
if [[ "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "ssh" ]]; then
  if command -v ssh-keygen >/dev/null 2>&1; then
    key_path="${SIGN_KEY:-${HOME}/.ssh/id_ed25519}"
    if [[ -n "$SIGN_KEY" || -f "$key_path" ]]; then
      ssh-keygen -Y sign -n "governance-manifest" -f "$key_path" "$MANIFEST_FILE"
      sig_created="ssh:${MANIFEST_FILE}.sig"
    fi
  fi
fi

if [[ "$sig_created" == "none" && ( "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "gpg" ) ]]; then
  if command -v gpg >/dev/null 2>&1; then
    if [[ -n "$SIGN_KEY" ]]; then
      gpg --batch --yes --armor --detach-sign -u "$SIGN_KEY" -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    else
      gpg --batch --yes --armor --detach-sign -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    fi
    sig_created="gpg:${MANIFEST_FILE}.asc"
  fi
fi

printf "Exported to: %s\nManifest:    %s\nSignature:   %s\n" "$OUT_DIR" "$MANIFEST_FILE" "$sig_created"
(
  cd "$OUT_DIR"
  sha256sum -c GOVERNANCE_MANIFEST.sha256
  ssh-keygen -Y verify -f ~/.ssh/allowed_signers -I "re1Lucky365" -n "governance-manifest" -s GOVERNANCE_MANIFEST.sha256.sig < GOVERNANCE_MANIFEST.sha256
)
unshare --net make verify-all
manifest.shGOVERNANCE_MANIFEST.sha256.sigexport OUT_DIR="/home/re1Lucky365/yt-sponsor-monitor-hub/inbox/governance_drop_$(date -u +%Y%m%dT%H%M%SZ)"
export SIGN_MODE="ssh"
./scripts/export_signed_governance_manifest.sh
chmod -R a-w "$OUT_DIR"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")200OWNER="${GITHUB_OWNER:-re1Lucky365}"REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OWNER="${GITHUB_OWNER:-re1Lucky365}"How do I prove that I am the rightfull owner I cannot process or interact with the explicit adult URL pasted inside your message.
For the script, checksum verification, and read-only One-Way-In / No-Way-Out drop commands you pasted: your paste duplicated the script block, verification block, and environment variables, and put the chmod -R a-w "$OUT_DIR" and export OUT_DIR=... lines after the export script rather than before it.
Here is the clean, non-duplicated execution sequence for re1Lucky365 (sovereign-global-law-hub and yt-sponsor-monitor-hub):10🔄 **Synced 1 commit from GitHub**

**Commits:** 'Revert reviewed branch file changes' by re1Lucky365
**Files:** 1 changed (+0 -46), 1 deletedWe already had everything written in my GitHub I need to rebuild everything under adpBetty🔄 **Synced 1 commit from GitHub**

**Commits:** 'Revert reviewed branch file changes' by re1Lucky365
**Files:** 1 changed (+0 -46), 1 deletedWe already had everything written in my GitHub I need to rebuild everything under adpBetty# View commit metadata, signature status, and changed/deleted file list
git log --show-signature --stat -n 1

# Inspect the 46 removed lines on the modified file
git show --stat --patch HEAD
adpBetty/
├── config/
│   └── egress-policy.yaml          # Deny outbound traffic except approved endpoints
├── schemas/
│   └── record.schema.json          # JSON Schema for incoming records
├── pipeline/
│   ├── ingest_dedup.py             # SHA-256 record_id dedup -> JSONL, CSV, SQLite
│   └── verify_manifest.py          # Verify MANIFEST.sha256 checksums
├── tests/
│   └── test_ingest_dedup.py        # Duplicate, schema, and hash tampering tests
├── Makefile                        # Clean, test, lint, and manifest targets
└── .github/workflows/ci.yml        # Automated lint, test, and secret checks
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
import csv
import hashlib
import json
from pathlib import Path


def canonical_hash(payload: dict) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def run_pipeline(input_dir: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    seen_ids: set[str] = set()
    accepted: list[dict] = []
    skipped_duplicates = 0

    for path in sorted(input_dir.glob("*.jsonl")):
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                rec_id = record.get("record_id") or canonical_hash(record)
                if rec_id in seen_ids:
                    skipped_duplicates += 1
                    continue
                seen_ids.add(rec_id)
                record["record_id"] = rec_id
                accepted.append(record)

    jsonl_out = out_dir / "dedup_records.jsonl"
    with jsonl_out.open("w", encoding="utf-8") as out_fh:
        for rec in accepted:
            out_fh.write(json.dumps(rec, sort_keys=True) + "\n")

    csv_out = out_dir / "summary.csv"
    with csv_out.open("w", newline="", encoding="utf-8") as csv_fh:
        writer = csv.writer(csv_fh)
        writer.writerow(["accepted_count", "skipped_duplicates"])
        writer.writerow([len(accepted), skipped_duplicates])

    manifest_lines = []
    for artifact in (jsonl_out, csv_out):
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}  {artifact.name}")

    (out_dir / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_pipeline(Path("inbox"), Path("out"))
# View commit metadata, signature status, and changed/deleted file list
git log --show-signature --stat -n 1

# Inspect the 46 removed lines on the modified file
git show --stat --patch HEAD
docker run --rm \
  --name adpbetty-pipeline \
  --network none \
  --cpus="2.0" \
  --memory="1g" \
  --memory-swap="1g" \
  --pids-limit="256" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=256m \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  -v "$(pwd)/inbox:/data/inbox:ro" \
  -v "$(pwd)/out:/data/out:rw" \
  python:3.12-slim \
  python3 /data/inbox/ingest_dedup.py
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]

        for rec in records:
            rec.setdefault("pipeline_tag", "adpBetty")
            rec["ingested_at"] = now_iso
            rec["record_id"] = canonical_sha256(rec)

            if "sponsor_id" in rec:
                validate(instance=rec, schema=sponsor_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_sponsors
                    (record_id, sponsor_id, sponsor_name, category, channel_id, video_id, disclosure_type, status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["sponsor_id"],
                        rec["sponsor_name"],
                        rec.get("category", "general"),
                        rec["channel_id"],
                        rec["video_id"],
                        rec.get("disclosure_type", "unverified"),
                        rec["status"],
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_sponsors.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
            else:
                validate(instance=rec, schema=channel_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_channels
                    (record_id, channel_id, handle, title, subscriber_count, monetization_status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["channel_id"],
                        rec["handle"],
                        rec.get("title", ""),
                        rec.get("subscriber_count", 0),
                        rec.get("monetization_status", "unknown"),
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_channels.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn.commit()

    # Export summary CSV
    rows = conn.execute("SELECT * FROM sponsor_channel_summary").fetchall()
    with open(STORE_DIR / "sponsor_channel_summary.csv", "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["handle", "channel_id", "total_sponsorships", "active_deals"])
        writer.writerows(rows)

    conn.close()
    write_manifest(STORE_DIR)


if __name__ == "__main__":
    run_ingestion()
.PHONY: ingest verify-manifest lock-staging test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

verify-manifest:
	cd data/store && sha256sum -c MANIFEST.sha256

lock-staging:
	chmod -R a-w data/staging

test:
	pytest -v
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   └── governance_credentials.schema.json   # NEW: Master keys, badges, permissions, licenses
├── pipelines/
│   └── ingest_yt_sponsors.py                # Routes & deduplicates all 4 entity domains
├── tests/
│   ├── test_yt_sponsor_hub.py
│   └── test_governance_credentials.py       # NEW: Schema, view, and tamper tests
└── data/store/
    ├── adpbetty_yt_monitor.db
    ├── governance_credentials.jsonl
    ├── governance_domain_summary.csv
    └── MANIFEST.sha256
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/governance_credentials.schema.json",
  "title": "GovernanceCredentialRecord",
  "type": "object",
  "required": [
    "record_id",
    "credential_id",
    "credential_category",
    "subject_id",
    "subject_domain",
    "grant_code",
    "issuer",
    "status",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "credential_id": { "type": "string", "minLength": 1 },
    "credential_category": {
      "type": "string",
      "enum": ["master_key", "badge", "permission", "license"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": ["youtube_channel", "youtube_sponsor", "hollywood_entertainment", "system_operator"]
    },
    "grant_code": { "type": "string", "minLength": 1 },
    "key_fingerprint_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "scope": { "type": "string" },
    "issuer": { "type": "string", "minLength": 1 },
    "expires_at": { "type": "string" },
    "status": {
      "type": "string",
      "enum": ["active", "pending", "suspended", "revoked", "expired"]
    },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "allOf": [
    {
      "if": {
        "properties": { "credential_category": { "const": "master_key" } }
      },
      "then": {
        "required": ["key_fingerprint_sha256"]
      }
    }
  ],
  "additionalProperties": false
}
CREATE TABLE IF NOT EXISTS governance_credentials (
    record_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    credential_category TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    grant_code TEXT NOT NULL,
    key_fingerprint_sha256 TEXT,
    scope TEXT,
    issuer TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS governance_domain_summary AS
SELECT
    subject_domain,
    credential_category,
    COUNT(record_id) AS total_credentials,
    SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count,
    SUM(CASE WHEN status IN ('revoked', 'suspended', 'expired') THEN 1 ELSE 0 END) AS inactive_count
FROM governance_credentials
GROUP BY subject_domain, credential_category;
[
  {
    "credential_id": "MK-ADPBETTY-ROOT-01",
    "credential_category": "master_key",
    "subject_id": "re1Lucky365",
    "subject_domain": "system_operator",
    "grant_code": "MASTER_SIGNING_AUTHORITY",
    "key_fingerprint_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scope": "manifest_sign_and_lock",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  },
  {
    "credential_id": "BDG-YT-PARTNER-01",
    "credential_category": "badge",
    "subject_id": "UC_TEST_001",
    "subject_domain": "youtube_channel",
    "grant_code": "VERIFIED_OFFICIAL_CHANNEL",
    "scope": "youtube_partner_program",
    "issuer": "YouTube-Trust-Verification",
    "status": "active"
  },
  {
    "credential_id": "PRM-SPONSOR-DISCLOSE-01",
    "credential_category": "permission",
    "subject_id": "SP_STUDIO_99",
    "subject_domain": "youtube_sponsor",
    "grant_code": "PAID_PROMOTION_PLACEMENT_OK",
    "scope": "video_sponsorship_integration",
    "issuer": "FTC-Disclosure-Compliance",
    "status": "active"
  },
  {
    "credential_id": "LIC-HW-SYNC-2026-01",
    "credential_category": "license",
    "subject_id": "HW_FILM_2026_01",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "GLOBAL_TRAILER_SYNC_AND_CLIP_RIGHTS",
    "scope": "theatrical_and_digital_promo",
    "issuer": "Apex-Pictures-Legal",
    "expires_at": "2027-12-31T23:59:59Z",
    "status": "active"
  }
]
            elif "credential_id" in rec and "credential_category" in rec:
                validate(instance=rec, schema=governance_schema)
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO governance_credentials
                        (record_id, credential_id, credential_category, subject_id, subject_domain,
                         grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status,
                         pipeline_tag, ingested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["record_id"],
                            rec["credential_id"],
                            rec["credential_category"],
                            rec["subject_id"],
                            rec["subject_domain"],
                            rec["grant_code"],
                      docker stats --no-stream --format "table {{.Name}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.MemPerc}}\t{{.PIDs}}"
# 1. Create an isolated network with no default external route
docker network create --internal adpbetty-net

# 2. Run a bounded worker attached only to that internal network
docker run --rm \
  --name adpbetty-worker \
  --network adpbetty-net \
  --cpus="1.5" \
  --memory="512m" \
  --memory-swap="512m" \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=128m \
  --cap-drop=ALL \
  --security-opt no-new-privileges:true \
  alpine:3.21 \
  sh -c 'ip route; wget -T 3 -q -O - http://1.1.1.1 || echo "Egress blocked"'
4mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]

        for rec in records:
            rec.setdefault("pipeline_tag", "adpBetty")
            rec["ingested_at"] = now_iso
            rec["record_id"] = canonical_sha256(rec)

            if "sponsor_id" in rec:
                validate(instance=rec, schema=sponsor_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_sponsors
                    (record_id, sponsor_id, sponsor_name, category, channel_id, video_id, disclosure_type, status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["sponsor_id"],
                        rec["sponsor_name"],
                        rec.get("category", "general"),
                        rec["channel_id"],
                        rec["video_id"],
                        rec.get("disclosure_type", "unverified"),
                        rec["status"],
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_sponsors.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
            else:
                validate(instance=rec, schema=channel_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_channels
                    (record_id, channel_id, handle, title, subscriber_count, monetization_status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["channel_id"],
                        rec["handle"],
                        rec.get("title", ""),
                        rec.get("subscriber_count", 0),
                        rec.get("monetization_status", "unknown"),
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_channels.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn.commit()

    # Export summary CSV
    rows = conn.execute("SELECT * FROM sponsor_channel_summary").fetchall()
    with open(STORE_DIR / "sponsor_channel_summary.csv", "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["handle", "channel_id", "total_sponsorships", "active_deals"])
        writer.writerows(rows)

    conn.close()
    write_manifest(STORE_DIR)


if __name__ == "__main__":
    run_ingestion()
.PHONY: ingest verify-manifest lock-staging test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

verify-manifest:
	cd data/store && sha256sum -c MANIFEST.sha256

lock-staging:
	chmod -R a-w data/staging

test:
	pytest -v
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   └── governance_credentials.schema.json   # NEW: Master keys, badges, permissions, licenses
├── pipelines/
│   └── ingest_yt_sponsors.py                # Routes & deduplicates all 4 entity domains
├── tests/
│   ├── test_yt_sponsor_hub.py
│   └── test_governance_credentials.py       # NEW: Schema, view, and tamper tests
└── data/store/
    ├── adpbetty_yt_monitor.db
    ├── governance_credentials.jsonl
    ├── governance_domain_summary.csv
    └── MANIFEST.sha256
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/governance_credentials.schema.json",
  "title": "GovernanceCredentialRecord",
  "type": "object",
  "required": [
    "record_id",
    "credential_id",
    "credential_category",
    "subject_id",
    "subject_domain",
    "grant_code",
    "issuer",
    "status",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "credential_id": { "type": "string", "minLength": 1 },
    "credential_category": {
      "type": "string",
      "enum": ["master_key", "badge", "permission", "license"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": ["youtube_channel", "youtube_sponsor", "hollywood_entertainment", "system_operator"]
    },
    "grant_code": { "type": "string", "minLength": 1 },
    "key_fingerprint_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "scope": { "type": "string" },
    "issuer": { "type": "string", "minLength": 1 },
    "expires_at": { "type": "string" },
    "status": {
      "type": "string",
      "enum": ["active", "pending", "suspended", "revoked", "expired"]
    },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "allOf": [
    {
      "if": {
        "properties": { "credential_category": { "const": "master_key" } }
      },
      "then": {
        "required": ["key_fingerprint_sha256"]
      }
    }
  ],
  "additionalProperties": false
}
CREATE TABLE IF NOT EXISTS governance_credentials (
    record_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    credential_category TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    grant_code TEXT NOT NULL,
    key_fingerprint_sha256 TEXT,
    scope TEXT,
    issuer TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS governance_domain_summary AS
SELECT
    subject_domain,
    credential_category,
    COUNT(record_id) AS total_credentials,
    SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count,
    SUM(CASE WHEN status IN ('revoked', 'suspended', 'expired') THEN 1 ELSE 0 END) AS inactive_count
FROM governance_credentials
GROUP BY subject_domain, credential_category;
[
  {
    "credential_id": "MK-ADPBETTY-ROOT-01",
    "credential_category": "master_key",
    "subject_id": "re1Lucky365",
    "subject_domain": "system_operator",
    "grant_code": "MASTER_SIGNING_AUTHORITY",
    "key_fingerprint_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scope": "manifest_sign_and_lock",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  },
  {
    "credential_id": "BDG-YT-PARTNER-01",
    "credential_category": "badge",
    "subject_id": "UC_TEST_001",
    "subject_domain": "youtube_channel",
    "grant_code": "VERIFIED_OFFICIAL_CHANNEL",
    "scope": "youtube_partner_program",
    "issuer": "YouTube-Trust-Verification",
    "status": "active"
  },
  {
    "credential_id": "PRM-SPONSOR-DISCLOSE-01",
    "credential_category": "permission",
    "subject_id": "SP_STUDIO_99",
    "subject_domain": "youtube_sponsor",
    "grant_code": "PAID_PROMOTION_PLACEMENT_OK",
    "scope": "video_sponsorship_integration",
    "issuer": "FTC-Disclosure-Compliance",
    "status": "active"
  },
  {
    "credential_id": "LIC-HW-SYNC-2026-01",
    "credential_category": "license",
    "subject_id": "HW_FILM_2026_01",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "GLOBAL_TRAILER_SYNC_AND_CLIP_RIGHTS",
    "scope": "theatrical_and_digital_promo",
    "issuer": "Apex-Pictures-Legal",
    "expires_at": "2027-12-31T23:59:59Z",
    "status": "active"
  }
]
            elif "credential_id" in rec and "credential_category" in rec:
                validate(instance=rec, schema=governance_schema)
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO governance_credentials
                        (record_id, credential_id, credential_category, subject_id, subject_domain,
                         grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status,
                         pipeline_tag, ingested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["record_id"],
                            rec["credential_id"],
                            rec["credential_category"],
                            rec["subject_id"],
                            rec["subject_domain"],
                            rec["grant_code"],
docker run --rm \
  --#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
{"record_id":"gov-mk-001","domain":"master_key","statute":"GOVERNANCE","title":"Custodian release attestation signing key policy","identifier":"key-policy:custodian-gpg-ssh-attestation","effective_date":"2026-11-26","verification_status":"verified","sha256":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"}
{"record_id":"gov-mk-002","domain":"master_key","statute":"GOVERNANCE","title":"ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard","identifier":"key-kdf:pbkdf2-hmac-sha256-fernet","effective_date":"2026-11-26","verification_status":"verified","sha256":"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"}
{"record_id":"gov-bdg-001","domain":"badge","statute":"GOVERNANCE","title":"SHA-256 manifest verification badge rule","identifier":"badge:sha256-verified","effective_date":"2026-11-26","verification_status":"verified","sha256":"4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"}
{"record_id":"gov-bdg-002","domain":"badge","statute":"GOVERNANCE","title":"Pending audit or checksum badge rule","identifier":"badge:needs-sha256","effective_date":"2026-11-26","verification_status":"pending_review","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}
{"record_id":"gov-prm-001","domain":"permission","statute":"GOVERNANCE","title":"Protected main branch signed commits and no force push","identifier":"branch:main:signed-commits-and-no-force-push","effective_date":"2026-11-26","verification_status":"verified","sha256":"872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"}
{"record_id":"gov-prm-002","domain":"permission","statute":"GOVERNANCE","title":"Read-only staging and output directory lock","identifier":"fs-acl:chmod-a-w-staging-outputs","effective_date":"2026-11-26","verification_status":"verified","sha256":"6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"}
{"record_id":"gov-lic-001","domain":"license","statute":"GOVERNANCE","title":"Canonical SPDX repository license declaration","identifier":"spdx:MIT","effective_date":"2026-11-26","verification_status":"verified","sha256":"d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"}
{"record_id":"gov-lic-002","domain":"license","statute":"GOVERNANCE","title":"Per-file SPDX license identifier header check","identifier":"spdx-header:required-on-source","effective_date":"2026-11-26","verification_status":"verified","sha256":"4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"}
README.mdingest_yt_sponsors.pytest_yt_sponsor_pipeline.pyyoutube_channel.schema.jsonyoutube_sponsor.schema.jsonci-monitor-pipeline.ymlone_way_egress_policy.yamlbundle.shscra-userra-mla-reference.md#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(rfrom __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

REQUIRED_FIELDS = {
    "record_id",
    "domain",
    "statute",
    "title",
    "identifier",
    "effective_date",
    "verification_status",
    "sha256",
}
EXPECTED_DOMAINS = {"master_key", "badge", "permission", "license"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_jsonl_records(jsonl_path: Path) -> list[dict]:
    assert jsonl_path.is_file(), f"Missing JSONL file: {jsonl_path}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        rec = json.loads(line)
        assert isinstance(rec, dict), f"Line {line_no} is not a JSON object"
        records.append(rec)
    assert records, "governance_records.jsonl must contain at least one record"
    return records


def _build_governance_db(records: list[dict], db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS governance_records (
            record_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            statute TEXT NOT NULL,
            title TEXT NOT NULL,
            identifier TEXT NOT NULL,
            effective_date TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            sha256 TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS governance_domain_summary AS
        SELECT
            domain,
            verification_status,
            COUNT(*) AS record_count
        FROM governance_records
        GROUP BY domain, verification_status
        ORDER BY domain, verification_status
        """
    )
    for rec in records:
        conn.execute(
            """
            INSERT OR REPLACE INTO governance_records (
                record_id, domain, statute, title, identifier,
                effective_date, verification_status, sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["record_id"],
                rec["domain"],
                rec["statute"],
                rec["title"],
                rec["identifier"],
                rec["effective_date"],
                rec["verification_status"],
                rec["sha256"],
            ),
        )
    conn.commit()
    return conn


def test_governance_jsonl_schema_and_sha256_format(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    seen_ids: set[str] = set()

    for rec in records:
        missing = REQUIRED_FIELDS - set(rec.keys())
        assert not missing, f"Missing required fields {missing} in record {rec}"

        for field in ("record_id", "domain", "statute", "title", "identifier", "verification_status"):
            assert isinstance(rec[field], str) and rec[field].strip(), f"Invalid {field} in {rec}"

        assert rec["record_id"] not in seen_ids, f"Duplicate record_id: {rec['record_id']}"
        seen_ids.add(rec["record_id"])

        assert DATE_ISO_RE.match(rec["effective_date"]), f"Invalid effective_date: {rec['effective_date']}"
        assert SHA256_HEX_RE.match(rec["sha256"]), f"Invalid SHA-256 hex digest: {rec['sha256']}"


def test_governance_domain_summary_counts_across_four_domains(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    db_path = tmp_path / "governance.db"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    conn = _build_governance_db(records, db_path)
    try:
        rows = conn.execute(
            "SELECT domain, verification_status, record_count FROM governance_domain_summary"
        ).fetchall()
    finally:
        conn.close()

    totals_by_domain: dict[str, int] = {}
    for domain, _status, count in rows:
        totals_by_domain[domain] = totals_by_domain.get(domain, 0) + int(count)

    assert set(totals_by_domain.keys()) == EXPECTED_DOMAINS
    assert totals_by_domain == {
        "master_key": 2,
        "badge": 2,
        "permission": 2,
        "license": 2,
    }
    assert ("badge", "verified", 1) in rows
    assert ("badge", "pending_review", 1) in rows
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrompath.is2026-11-2from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

REQUIRED_FIELDS = {
    "record_id",
    "domain",
    "statute",
    "title",
    "identifier",
    "effective_date",
    "verification_status",
    "sha256",
}
EXPECTED_DOMAINS = {"master_key", "badge", "permission", "license"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_jsonl_records(jsonl_path: Path) -> list[dict]:
    assert jsonl_path.is_file(), f"Missing JSONL file: {jsonl_path}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        rec = json.loads(line)
        assert isinstance(rec, dict), f"Line {line_no} is not a JSON object"
        records.append(rec)
    assert records, "governance_records.jsonl must contain at least one record"
    return records


def _build_governance_db(records: list[dict], db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS governance_records (
            record_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            statute TEXT NOT NULL,
            title TEXT NOT NULL,
            identifier TEXT NOT NULL,
            effective_date TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            sha256 TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS governance_domain_summary AS
        SELECT
            domain,
            verification_status,
            COUNT(*) AS record_count
        FROM governance_records
        GROUP BY domain, verification_status
        ORDER BY domain, verification_status
        """
    )
    for rec in records:
        conn.execute(
            """
            INSERT OR REPLACE INTO governance_records (
                record_id, domain, statute, title, identifier,
                effective_date, verification_status, sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["record_id"],
                rec["domain"],
                rec["statute"],
                rec["title"],
                rec["identifier"],
                rec["effective_date"],
                rec["verification_status"],
                rec["sha256"],
            ),
        )
    conn.commit()
    return conn


def test_governance_jsonl_schema_and_sha256_format(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    seen_ids: set[str] = set()

    for rec in records:
        missing = REQUIRED_FIELDS - set(rec.keys())
        assert not missing, f"Missing required fields {missing} in record {rec}"

        for field in ("record_id", "domain", "statute", "title", "identifier", "verification_status"):
            assert isinstance(rec[field], str) and rec[field].strip(), f"Invalid {field} in {rec}"

        assert rec["record_id"] not in seen_ids, f"Duplicate record_id: {rec['record_id']}"
        seen_ids.add(rec["record_id"])

        assert DATE_ISO_RE.match(rec["effective_date"]), f"Invalid effective_date: {rec['effective_date']}"
        assert SHA256_HEX_RE.match(rec["sha256"]), f"Invalid SHA-256 hex digest: {rec['sha256']}"


def test_governance_domain_summary_counts_across_four_domains(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    db_path = tmp_path / "governance.db"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    conn = _build_governance_db(records, db_path)
    try:
        rows = conn.execute(
            "SELECT domain, verification_status, record_count FROM governance_domain_summary"
        ).fetchall()
    finally:
        conn.close()

    totals_by_domain: dict[str, int] = {}
    for domain, _status, count in rows:
        totals_by_domain[domain] = totals_by_domain.get(domain, 0) + int(count)

    assert set(totals_by_domain.keys()) == EXPECTED_DOMAINS
    assert totals_by_domain == {
        "master_key": 2,
        "badge": 2,
        "permission": 2,
        "license": 2,
    }
    assert ("badge", "verified", 1) in rows
    assert ("badge", "pending_review", 1) in rows
branch.returncode#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in m30413413422https://play.google.com/store/apps/details?id=com.scopely.monopolygo#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, and SHA-256.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="${ROOT_DIR:-$HOME/adpbetty-workspace}"
OUT_BASE="${OUT_BASE:-$HOME/adpbetty-tracking}"
TRACKER_PY="${TRACKER_PY:-$HOME/adpbetty-workspace/master_auto_track.py}"
LAW_HUB_DIR="${LAW_HUB_DIR:-$ROOT_DIR/sovereign-global-law-hub}"
LOCK_FILE="${LOCK_FILE:-/tmp/master_auto_tracker.lock}"

mkdir -p "$OUT_BASE"
exec 9>"$LOCK_FILE"
flock -n 9 || {
  echo "[*] Another master_auto_tracker run is already in progress; exiting."
  exit 0
}

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_DIR="${OUT_BASE}/run_${STAMP}"
mkdir -p "$OUT_DIR"

python3 "$TRACKER_PY" --root "$ROOT_DIR" --out-dir "$OUT_DIR"

if [ -d "$LAW_HUB_DIR" ] && [ -f "$LAW_HUB_DIR/Makefile" ]; then
  if grep -q '^verify-docs-sync:' "$LAW_HUB_DIR/Makefile"; then
    make -C "$LAW_HUB_DIR" verify-docs-sync
  fi
fi

(
  cd "$OUT_DIR"
  sha256sum -c MASTER_MANIFEST.sha256
)

chmod -R a-w "$OUT_DIR"
ln -sfn "$OUT_DIR" "${OUT_BASE}/latest"
echo "[+] Sealed read-only snapshot at $OUT_DIR (latest -> $OUT_DIR)"
0[Unit]
Description=Master Auto Tracker Snapshot & Verification

[Service]
Type=oneshot
ExecStart=%h/adpbetty-workspace/master_auto_tracker.sh
9[Unit]
Description=Run Master Auto Tracker Every 6 Hours

[Timer]
OnBootSec=5m
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
tracker.shEvery 6 Hourartifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, and SHA-256.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, and SHA-256.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
head.returncodebranch.returncode1https://play.google.com/store/apps/details?id=com.scopely.monopolygofrom __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

REQUIRED_FIELDS = {
    "record_id",
    "domain",
    "statute",
    "title",
    "identifier",
    "effective_date",
    "verification_status",
    "sha256",
}
EXPECTED_DOMAINS = {"master_key", "badge", "permission", "license"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_jsonl_records(jsonl_path: Path) -> list[dict]:
    assert jsonl_path.is_file(), f"Missing JSONL file: {jsonl_path}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        rec = json.loads(line)
        assert isinstance(rec, dict), f"Line {line_no} is not a JSON object"
        records.append(rec)
    assert records, "governance_records.jsonl must contain at least one record"
    return records


def _build_governance_db(records: list[dict], db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS governance_records (
            record_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            statute TEXT NOT NULL,
            title TEXT NOT NULL,
            identifier TEXT NOT NULL,
            effective_date TEXT NOT NULL,
            verification_status TEXT NOT NULL,
  artifact.nameartifact.namefrom __future__ import annotations

import importlib.util
import json
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest


def _load_module(module_path: Path):
    spec = importlib.util.spec_from_file_location("master_auto_track", module_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _invoke_master_auto_track(
    script_path: Path,
    baseline_path: Path,
    current_path: Path,
    report_jsonl: Path,
    db_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Invoke master_auto_track.py via a known Python entrypoint or CLI subprocess."""
    module = _load_module(script_path)

    for fn_name in ("run_drift_tracker", "run_auto_track", "track_drift", "sync_and_detect_drift"):
        fn = getattr(module, fn_name, None)
        if callable(fn):
            fn(
                baseline_path=baseline_path,
                current_path=current_path,
                report_path=report_jsonl,
                db_path=db_path,
            )
            return

    main_fn = getattr(module, "main", None)
    argv = [
        str(script_path),
        "--baseline",
        str(baseline_path),
        "--current",
        str(current_path),
        "--report",
        str(report_jsonl),
        "--db",
        str(db_path),
    ]
    if callable(main_fn):
        monkeypatch.setattr(sys, "argv", argv)
        result = main_fn()
        if isinstance(result, int) and result != 0:
            raise AssertionError(f"master_auto_track.main() exited with {result}")
        return

    proc = subprocess.run(
        [sys.executable, *argv],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"master_auto_track.py failed (rc={proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )


def _read_jsonl(report_jsonl: Path) -> list[dict[str, Any]]:
    assert report_jsonl.exists(), f"Expected {report_jsonl} to be created"
    lines = [line.strip() for line in report_jsonl.read_text(encoding="utf-8").splitlines() if line.strip()]
    return [json.loads(line) for line in lines]


def _read_drift_summary(db_path: Path) -> list[dict[str, Any]]:
    assert db_path.exists(), f"Expected SQLite DB {db_path} to be created"
    with sqlite3.connect(db_path) as conn:
        conn.row_factory = sqlite3.Row
        obj = conn.execute(
            "SELECT name FROM sqlite_master WHERE type IN ('table', 'view') AND name = 'drift_summary'"
        ).fetchone()
        assert obj is not None, "Expected table or view 'drift_summary' in SQLite database"
        rows = conn.execute("SELECT * FROM drift_summary").fetchall()
        return [dict(row) for row in rows]


def _extract_drift_type(entry: dict[str, Any]) -> str:
    for key in ("drift_type", "change_type", "status", "event_type", "kind", "action"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().lower()
    return json.dumps(entry, sort_keys=True).lower()


def _extract_item_id(entry: dict[str, Any]) -> str:
    for key in ("item_id", "id", "record_id", "key", "name", "target_id"):
        val = entry.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return json.dumps(entry, sort_keys=True)


def test_missing_and_changed_items_logged_to_jsonl_and_sqlite_drift_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "master_auto_track.py"
    if not script_path.exists():
        # Fallback if placed under scripts/
        script_path = repo_root / "scripts" / "master_auto_track.py"
    assert script_path.exists(), "Could not locate master_auto_track.py"

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    current_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb999", "version": 2},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )

    # 1. Verify drift_report.jsonl contains both missing and changed entries, excluding unchanged
    entries = _read_jsonl(report_jsonl)
    assert len(entries) >= 2, f"Expected at least 2 drift entries, got {entries}"

    by_id = {_extract_item_id(e): e for e in entries}
    assert "item-missing" in by_id, f"Missing item not found in drift_report.jsonl: {entries}"
    assert "item-changed" in by_id, f"Changed item not found in drift_report.jsonl: {entries}"
    assert "item-unchanged" not in by_id, "Unchanged item should not be logged as drift"

    missing_type = _extract_drift_type(by_id["item-missing"])
    changed_type = _extract_drift_type(by_id["item-changed"])
    assert any(token in missing_type for token in ("missing", "removed", "absent", "deleted")), (
        f"Unexpected drift classification for missing item: {by_id['item-missing']}"
    )
    assert any(token in changed_type for token in ("changed", "modified", "updated", "drift")), (
        f"Unexpected drift classification for changed item: {by_id['item-changed']}"
    )

    # 2. Verify SQLite drift_summary reflects missing and changed counts/records
    summary_rows = _read_drift_summary(db_path)
    assert len(summary_rows) >= 1, "Expected rows in SQLite drift_summary"

    flattened_summary = " ".join(
        f"{k}={v}" for row in summary_rows for k, v in row.items() if v is not None
    ).lower()

    assert any(token in flattened_summary for token in ("missing", "removed", "absent")), (
        f"Expected missing count/status in drift_summary, got: {summary_rows}"
    )
    assert any(token in flattened_summary for token in ("changed", "modified", "updated")), (
        f"Expected changed count/status in drift_summary, got: {summary_rows}"
    )

    # Check numeric counts when summary uses aggregate columns (e.g., missing_count, changed_count, total_drift)
    numeric_values = [
        v for row in summary_rows for v in row.values() if isinstance(v, (int, float)) and not isinstance(v, bool)
    ]
    assert any(v >= 1 for v in numeric_values), (
        f"Expected positive drift count in drift_summary rows, got: {summary_rows}"
    )
2importlib.utilmaster_auto_track.pyspec.loaderdef test_idempotent_rerun_does_not_duplicate_jsonl_or_double_count_summary(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[1]
    script_path = repo_root / "master_auto_track.py"
    if not script_path.exists():
        script_path = repo_root / "scripts" / "master_auto_track.py"
    assert script_path.exists(), "Could not locate master_auto_track.py"

    baseline_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb222", "version": 1},
        {"id": "item-missing", "name": "Removed Record", "sha256": "ccc333", "version": 1},
    ]
    current_items = [
        {"id": "item-unchanged", "name": "Unchanged Record", "sha256": "aaa111", "version": 1},
        {"id": "item-changed", "name": "Mutable Record", "sha256": "bbb999", "version": 2},
    ]

    baseline_path = tmp_path / "baseline.json"
    current_path = tmp_path / "current.json"
    report_jsonl = tmp_path / "drift_report.jsonl"
    db_path = tmp_path / "drift_track.sqlite"

    baseline_path.write_text(json.dumps(baseline_items, indent=2), encoding="utf-8")
    current_path.write_text(json.dumps(current_items, indent=2), encoding="utf-8")

    # First run
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )
    first_entries = _read_jsonl(report_jsonl)
    first_summary = _read_drift_summary(db_path)

    # Second run with identical baseline and current inputs
    _invoke_master_auto_track(
        script_path=script_path,
        baseline_path=baseline_path,
        current_path=current_path,
        report_jsonl=report_jsonl,
        db_path=db_path,
        monkeypatch=monkeypatch,
    )
    second_entries = _read_jsonl(report_jsonl)
    second_summary = _read_drift_summary(db_path)

    # Assert no duplicate JSONL lines on re-run
    assert len(second_entries) == len(first_entries), (
        f"Expected idempotent JSONL entry count ({len(first_entries)}), got {len(second_entries)}"
    )
    first_canonical = sorted(json.dumps(e, sort_keys=True) for e in first_entries)
    second_canonical = sorted(json.dumps(e, sort_keys=True) for e in second_entries)
    assert second_canonical == first_canonical, "Re-run modified or duplicated drift_report.jsonl entries"

    # Assert SQLite drift_summary counts/rows are not double-counted
    assert len(second_summary) == len(first_summary), (
        f"Expected idempotent drift_summary row count ({len(first_summary)}), got {len(second_summary)}"
    )

    first_numbers = sorted(
        v
        for row in first_summary
        for v in row.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    second_numbers = sorted(
        v
        for row in second_summary
        for v in row.values()
        if isinstance(v, (int, float)) and not isinstance(v, bool)
    )
    assert second_numbers == first_numbers, (
        f"Drift summary numeric totals changed across idempotent re-run: {first_summary} -> {second_summary}"
    )
proc.returncodetrack.pyfsck.returncode1status.returncodebranch.returncode#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(shead.returncodeargs.baseline#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
status.returncode
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, SHA-256 hashes, and baseline drift."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MANIFEST_LINE_RE = re.compile(r"^([0-9a-fA-F]{64})\s+\*?(.+)$")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def load_baseline_entries(baseline_path: Path, root: Path) -> list[dict]:
    """Load expected items from a SHA-256 manifest or CSV file."""
    if not baseline_path.is_file():
        raise FileNotFoundError(f"Baseline file does not exist: {baseline_path}")

    entries: list[dict] = []
    if baseline_path.suffix.lower() == ".csv":
        with baseline_path.open("r", encoding="utf-8", newline="") as handle:
            reader = csv.DictReader(handle)
            for idx, row in enumerate(reader, start=1):
                clean_row = {k.strip(): (v or "").strip() for k, v in row.items() if k}
                digest = (
                    clean_row.get("sha256")
                    or clean_row.get("sha256_digest")
                    or clean_row.get("expected_sha256")
                    or ""
                ).lower()
                raw_path = (
                    clean_row.get("path")
                    or clean_row.get("file_path")
                    or clean_row.get("identifier")
                    or clean_row.get("rule_id")
                    or f"csv_row_{idx}"
                )
                resolved_path = str((root / raw_path).resolve()) if not Path(raw_path).is_absolute() else str(Path(raw_path).resolve())
                entries.append({
                    "source_ref": raw_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest if SHA256_RE.match(digest) else "",
                })
    else:
        for line_no, raw_line in enumerate(baseline_path.read_text(encoding="utf-8").splitlines(), start=1):
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            match = MANIFEST_LINE_RE.match(line)
            if match:
                digest, rel_path = match.group(1).lower(), match.group(2).strip()
                resolved_path = str((root / rel_path).resolve()) if not Path(rel_path).is_absolute() else str(Path(rel_path).resolve())
                entries.append({
                    "source_ref": rel_path,
                    "resolved_path": resolved_path,
                    "expected_sha256": digest,
                })
            else:
                entries.append({
                    "source_ref": f"manifest_line_{line_no}",
                    "resolved_path": "",
                    "expected_sha256": "",
                    "parse_error": f"Unrecognized manifest line: {line}",
                })
    return entries


def compare_against_baseline(records: list[dict], baseline_entries: list[dict], root: Path) -> list[dict]:
    """Return drift records for missing or digest-changed items."""
    by_resolved_path: dict[str, dict] = {}
    by_basename: dict[str, list[dict]] = {}
    all_observed_digests: set[str] = set()

    for rec in records:
        if rec.get("kind") not in ("file", "archive"):
            continue
        p = Path(rec["path"])
        resolved = str(p.resolve())
        by_resolved_path[resolved] = rec
        by_basename.setdefault(p.name, []).append(rec)
        if rec.get("sha256"):
            all_observed_digests.add(rec["sha256"].lower())

    drift_events: list[dict] = []
    seen_events: set[tuple[str, str, str]] = set()

    for item in baseline_entries:
        source_ref = item["source_ref"]
        expected_sha = item.get("expected_sha256", "")
        resolved_path = item.get("resolved_path", "")

        matched_rec = by_resolved_path.get(resolved_path) if resolved_path else None
        if matched_rec is None and source_ref:
            candidates = by_basename.get(Path(source_ref).name, [])
            if len(candidates) == 1:
                matched_rec = candidates[0]

        if matched_rec is None:
            # If expected_sha exists anywhere in indexed files, treat as moved/present; otherwise missing
            if expected_sha and expected_sha in all_observed_digests:
                continue
            event_key = ("missing", source_ref, expected_sha)
            if event_key not in seen_events:
                seen_events.add(event_key)
                drift_events.append({
                    "event_id": sha256_bytes(f"missing:{source_ref}:{expected_sha}".encode()),
                    "status": "missing",
                    "source_ref": source_ref,
                    "observed_path": matched_rec["path"] if matched_rec else "",
                    "expected_sha256": expected_sha,
                    "actual_sha256": "",
                    "detail": item.get("parse_error", "Target item not found in indexed files"),
                })
        else:
            actual_sha = (matched_rec.get("sha256") or "").lower()
            if expected_sha and actual_sha != expected_sha:
                event_key = ("changed", matched_rec["path"], f"{expected_sha}->{actual_sha}")
                if event_key not in seen_events:
                    seen_events.add(event_key)
                    drift_events.append({
                        "event_id": sha256_bytes(f"changed:{matched_rec['path']}:{expected_sha}:{actual_sha}".encode()),
                        "status": "changed",
                        "source_ref": source_ref,
                        "observed_path": matched_rec["path"],
                        "expected_sha256": expected_sha,
                        "actual_sha256": actual_sha,
                        "detail": "SHA-256 digest differs from baseline",
                    })

    return drift_events


def write_master_outputs(records: list[dict], out_dir: Path, drift_events: list[dict] | None = None) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    drift_jsonl_path = out_dir / "drift_report.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    events = drift_events or []

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    with drift_jsonl_path.open("w", encoding="utf-8") as df:
        for ev in events:
            df.write(json.dumps(ev, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS drift_events (
                event_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                observed_path TEXT NOT NULL,
                expected_sha256 TEXT NOT NULL,
                actual_sha256 TEXT NOT NULL,
                detail TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS drift_summary AS
            SELECT
                status,
                COUNT(*) AS event_count
            FROM drift_events
            GROUP BY status
            ORDER BY status
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        for ev in events:
            conn.execute(
                """
                INSERT OR REPLACE INTO drift_events (
                    event_id, status, source_ref, observed_path,
                    expected_sha256, actual_sha256, detail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ev["event_id"],
                    ev["status"],
                    ev["source_ref"],
                    ev["observed_path"],
                    ev["expected_sha256"],
                    ev["actual_sha256"],
                    ev["detail"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, drift_jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, SHA-256, and drift.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--baseline",
        type=Path,
        default=None,
        help="Optional SHA-256 manifest or CSV file to compare against for missing/changed items",
    )
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    drift_events: list[dict] = []
    if args.baseline is not None:
        baseline_entries = load_baseline_entries(args.baseline, args.root)
        drift_events = compare_against_baseline(records, baseline_entries, args.root)
    write_master_outputs(records, args.out_dir, drift_events)


if __name__ == "__main__":
    main()
head.returncodebranch.returncodeartifact.nameartifact.name1artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(s
artifact.nameartifact.name
artifact.nameartifact.name
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, and SHA-256.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
#!/usr/bin/env python3
"""Master tracker for files, archives, Git repositories, and SHA-256 manifests."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {
        "repo_path": str(repo_dir),
        "head": "",
        "branch": "",
        "dirty": False,
        "unreachable_objects": 0,
    }
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path, exclude_dirs: set[str]) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        current_resolved = current_path.resolve()

        if current_resolved == out_resolved or out_resolved in current_resolved.parents:
            dirs[:] = []
            continue

        dirs[:] = sorted(
            d for d in dirs
            if d not in exclude_dirs and not (current_path / d).is_symlink()
        )

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Master tracker for files, archives, Git state, and SHA-256.")
    parser.add_argument("--root", type=Path, required=True, help="Root workspace directory to scan")
    parser.add_argument("--out-dir", type=Path, required=True, help="Destination directory for outputs")
    parser.add_argument(
        "--exclude-dir",
        action="append",
        default=[],
        help="Directory name to skip (repeatable; e.g., .git, __pycache__, .venv)",
    )
    args = parser.parse_args()

    excludes = {"__pycache__", ".venv", "venv", "node_modules", *args.exclude_dir}
    records = collect_records(args.root, args.out_dir, excludes)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
head.returncodebranch.returncode1https://play.google.com/store/apps/details?id=com.scopely.monopolygofrom __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

REQUIRED_FIELDS = {
    "record_id",
    "domain",
    "statute",
    "title",
    "identifier",
    "effective_date",
    "verification_status",
    "sha256",
}
EXPECTED_DOMAINS = {"master_key", "badge", "permission", "license"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_jsonl_records(jsonl_path: Path) -> list[dict]:
    assert jsonl_path.is_file(), f"Missing JSONL file: {jsonl_path}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        rec = json.loads(line)
        assert isinstance(rec, dict), f"Line {line_no} is not a JSON object"
        records.append(rec)
    assert records, "governance_records.jsonl must contain at least one record"
    return records


def _build_governance_db(records: list[dict], db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS governance_records (
            record_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            statute TEXT NOT NULL,
            title TEXT NOT NULL,
            identifier TEXT NOT NULL,
            effective_date TEXT NOT NULL,
            verification_status TEXT NOT NULL,
  
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

import pytest

REQUIRED_FIELDS = {
    "record_id",
    "domain",
    "statute",
    "title",
    "identifier",
    "effective_date",
    "verification_status",
    "sha256",
}
EXPECTED_DOMAINS = {"master_key", "badge", "permission", "license"}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DATE_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _load_jsonl_records(jsonl_path: Path) -> list[dict]:
    assert jsonl_path.is_file(), f"Missing JSONL file: {jsonl_path}"
    records: list[dict] = []
    for line_no, raw_line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue
        rec = json.loads(line)
        assert isinstance(rec, dict), f"Line {line_no} is not a JSON object"
        records.append(rec)
    assert records, "governance_records.jsonl must contain at least one record"
    return records


def _build_governance_db(records: list[dict], db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS governance_records (
            record_id TEXT PRIMARY KEY,
            domain TEXT NOT NULL,
            statute TEXT NOT NULL,
            title TEXT NOT NULL,
            identifier TEXT NOT NULL,
            effective_date TEXT NOT NULL,
            verification_status TEXT NOT NULL,
            sha256 TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE VIEW IF NOT EXISTS governance_domain_summary AS
        SELECT
            domain,
            verification_status,
            COUNT(*) AS record_count
        FROM governance_records
        GROUP BY domain, verification_status
        ORDER BY domain, verification_status
        """
    )
    for rec in records:
        conn.execute(
            """
            INSERT OR REPLACE INTO governance_records (
                record_id, domain, statute, title, identifier,
                effective_date, verification_status, sha256
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec["record_id"],
                rec["domain"],
                rec["statute"],
                rec["title"],
                rec["identifier"],
                rec["effective_date"],
                rec["verification_status"],
                rec["sha256"],
            ),
        )
    conn.commit()
    return conn


def test_governance_jsonl_schema_and_sha256_format(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    seen_ids: set[str] = set()

    for rec in records:
        missing = REQUIRED_FIELDS - set(rec.keys())
        assert not missing, f"Missing required fields {missing} in record {rec}"

        for field in ("record_id", "domain", "statute", "title", "identifier", "verification_status"):
            assert isinstance(rec[field], str) and rec[field].strip(), f"Invalid {field} in {rec}"

        assert rec["record_id"] not in seen_ids, f"Duplicate record_id: {rec['record_id']}"
        seen_ids.add(rec["record_id"])

        assert DATE_ISO_RE.match(rec["effective_date"]), f"Invalid effective_date: {rec['effective_date']}"
        assert SHA256_HEX_RE.match(rec["sha256"]), f"Invalid SHA-256 hex digest: {rec['sha256']}"


def test_governance_domain_summary_counts_across_four_domains(tmp_path: Path) -> None:
    jsonl_path = tmp_path / "governance_records.jsonl"
    db_path = tmp_path / "governance.db"
    sample_rows = [
        {"record_id": "gov-mk-001", "domain": "master_key", "statute": "GOVERNANCE", "title": "Custodian release attestation signing key policy", "identifier": "key-policy:custodian-gpg-ssh-attestation", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"},
        {"record_id": "gov-mk-002", "domain": "master_key", "statute": "GOVERNANCE", "title": "ZTV1 vault PBKDF2HMAC-SHA256 + Fernet key derivation standard", "identifier": "key-kdf:pbkdf2-hmac-sha256-fernet", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"},
        {"record_id": "gov-bdg-001", "domain": "badge", "statute": "GOVERNANCE", "title": "SHA-256 manifest verification badge rule", "identifier": "badge:sha256-verified", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a"},
        {"record_id": "gov-bdg-002", "domain": "badge", "statute": "GOVERNANCE", "title": "Pending audit or checksum badge rule", "identifier": "badge:needs-sha256", "effective_date": "2026-11-26", "verification_status": "pending_review", "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"record_id": "gov-prm-001", "domain": "permission", "statute": "GOVERNANCE", "title": "Protected main branch signed commits and no force push", "identifier": "branch:main:signed-commits-and-no-force-push", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "872e4e50ce9990d8b041330c47c9ddd11bec6b503ae9386a99da8584e9bb12c4"},
        {"record_id": "gov-prm-002", "domain": "permission", "statute": "GOVERNANCE", "title": "Read-only staging and output directory lock", "identifier": "fs-acl:chmod-a-w-staging-outputs", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b"},
        {"record_id": "gov-lic-001", "domain": "license", "statute": "GOVERNANCE", "title": "Canonical SPDX repository license declaration", "identifier": "spdx:MIT", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "d4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35"},
        {"record_id": "gov-lic-002", "domain": "license", "statute": "GOVERNANCE", "title": "Per-file SPDX license identifier header check", "identifier": "spdx-header:required-on-source", "effective_date": "2026-11-26", "verification_status": "verified", "sha256": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"},
    ]
    jsonl_path.write_text("\n".join(json.dumps(r) for r in sample_rows) + "\n", encoding="utf-8")

    records = _load_jsonl_records(jsonl_path)
    conn = _build_governance_db(records, db_path)
    try:
        rows = conn.execute(
            "SELECT domain, verification_status, record_count FROM governance_domain_summary"
        ).fetchall()
    finally:
        conn.close()

    totals_by_domain: dict[str, int] = {}
    for domain, _status, count in rows:
        totals_by_domain[domain] = totals_by_domain.get(domain, 0) + int(count)

    assert set(totals_by_domain.keys()) == EXPECTED_DOMAINS
    assert totals_by_domain == {
        "master_key": 2,
        "badge": 2,
        "permission": 2,
        "license": 2,
    }
    assert ("badge", "verified", 1) in rows
    assert ("badge", "pending_review", 1) in rows
branch.returncode#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in m
30413413422
#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(r
#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(r
#!/usr/bin/env python3
"""Index files, archive members, Git repository status, and SHA-256 digests into JSONL + SQLite."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import subprocess
import tarfile
import zipfile
from pathlib import Path


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def inspect_archive(path: Path) -> list[dict]:
    entries: list[dict] = []
    lower = path.name.lower()
    try:
        if lower.endswith(".zip") and zipfile.is_zipfile(path):
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    raw = zf.read(info.filename)
                    entries.append({
                        "member": info.filename,
                        "size": info.file_size,
                        "sha256": sha256_bytes(raw),
                    })
        elif lower.endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".tar")) and tarfile.is_tarfile(path):
            with tarfile.open(path, "r:*") as tf:
                for member in tf.getmembers():
                    if not member.isfile():
                        continue
                    extracted = tf.extractfile(member)
                    raw = extracted.read() if extracted else b""
                    entries.append({
                        "member": member.name,
                        "size": member.size,
                        "sha256": sha256_bytes(raw),
                    })
    except (OSError, zipfile.BadZipFile, tarfile.TarError) as exc:
        entries.append({"member": "<error>", "error": str(exc)})
    return entries


def git_repo_info(repo_dir: Path) -> dict | None:
    if not (repo_dir / ".git").exists():
        return None
    info: dict = {"repo_path": str(repo_dir), "head": "", "branch": "", "dirty": False, "unreachable_objects": 0}
    try:
        head = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if head.returncode == 0:
            info["head"] = head.stdout.strip()

        branch = subprocess.run(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if branch.returncode == 0:
            info["branch"] = branch.stdout.strip()

        status = subprocess.run(
            ["git", "-C", str(repo_dir), "status", "--porcelain"],
            capture_output=True, text=True, check=False, timeout=15,
        )
        if status.returncode == 0:
            info["dirty"] = bool(status.stdout.strip())

        fsck = subprocess.run(
            ["git", "-C", str(repo_dir), "fsck", "--unreachable", "--dangling", "--no-reflogs"],
            capture_output=True, text=True, check=False, timeout=30,
        )
        if fsck.returncode == 0:
            info["unreachable_objects"] = sum(
                1 for line in fsck.stdout.splitlines() if line.startswith(("unreachable ", "dangling "))
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        info["git_error"] = str(exc)
    return info


def collect_records(root: Path, out_dir: Path) -> list[dict]:
    records: list[dict] = []
    out_resolved = out_dir.resolve()

    for current_root, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if current_path.resolve() == out_resolved or out_resolved in current_path.resolve().parents:
            dirs[:] = []
            continue

        git_meta = git_repo_info(current_path)
        if git_meta is not None:
            git_payload = json.dumps(git_meta, sort_keys=True)
            records.append({
                "record_id": sha256_bytes(f"git:{current_path}:{git_meta.get('head','')}".encode()),
                "kind": "git_repo",
                "path": str(current_path),
                "size": 0,
                "sha256": sha256_bytes(git_payload.encode()),
                "archive_count": 0,
                "meta_json": git_payload,
            })

        for fname in sorted(files):
            fpath = current_path / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            try:
                st = fpath.lstat()
                digest = sha256_file(fpath)
            except OSError as exc:
                records.append({
                    "record_id": sha256_bytes(f"err:{fpath}:{exc}".encode()),
                    "kind": "file_error",
                    "path": str(fpath),
                    "size": 0,
                    "sha256": "",
                    "archive_count": 0,
                    "meta_json": json.dumps({"error": str(exc)}, sort_keys=True),
                })
                continue

            archive_entries = inspect_archive(fpath)
            kind = "archive" if archive_entries else "file"
            meta = {
                "mode": oct(st.st_mode & 0o7777),
                "mtime_ns": st.st_mtime_ns,
                "archive_entries": archive_entries,
            }
            records.append({
                "record_id": sha256_bytes(f"{kind}:{fpath}:{digest}".encode()),
                "kind": kind,
                "path": str(fpath),
                "size": st.st_size,
                "sha256": digest,
                "archive_count": len(archive_entries),
                "meta_json": json.dumps(meta, sort_keys=True),
            })

        dirs.sort()

    return records


def write_master_outputs(records: list[dict], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    jsonl_path = out_dir / "master_records.jsonl"
    db_path = out_dir / "master_tracker.db"
    manifest_path = out_dir / "MASTER_MANIFEST.sha256"

    seen: set[str] = set()
    unique_records: list[dict] = []
    for rec in records:
        rid = rec["record_id"]
        if rid not in seen:
            seen.add(rid)
            unique_records.append(rec)

    with jsonl_path.open("w", encoding="utf-8") as jf:
        for rec in unique_records:
            jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn = sqlite3.connect(db_path)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS master_records (
                record_id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                archive_count INTEGER NOT NULL,
                meta_json TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE VIEW IF NOT EXISTS tracker_summary AS
            SELECT
                kind,
                COUNT(*) AS item_count,
                SUM(size) AS total_bytes,
                SUM(archive_count) AS total_archive_members
            FROM master_records
            GROUP BY kind
            """
        )
        for rec in unique_records:
            conn.execute(
                """
                INSERT OR REPLACE INTO master_records (
                    record_id, kind, path, size, sha256, archive_count, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec["record_id"],
                    rec["kind"],
                    rec["path"],
                    rec["size"],
                    rec["sha256"],
                    rec["archive_count"],
                    rec["meta_json"],
                ),
            )
        conn.commit()
    finally:
        conn.close()

    with manifest_path.open("w", encoding="utf-8") as mf:
        for artifact in (jsonl_path, db_path):
            mf.write(f"{sha256_file(artifact)}  {artifact.name}\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Index files, archives, Git status, and SHA-256 hashes.")
    parser.add_argument("--root", type=Path, required=True, help="Target directory or workspace root to index")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output directory for JSONL, SQLite, and manifest")
    args = parser.parse_args()

    records = collect_records(args.root, args.out_dir)
    write_master_outputs(records, args.out_dir)


if __name__ == "__main__":
    main()
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(r
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]

        for rec in records:
            rec.setdefault("pipeline_tag", "adpBetty")
            rec["ingested_at"] = now_iso
            rec["record_id"] = canonical_sha256(rec)

            if "sponsor_id" in rec:
                validate(instance=rec, schema=sponsor_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_sponsors
                    (record_id, sponsor_id, sponsor_name, category, channel_id, video_id, disclosure_type, status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["sponsor_id"],
                        rec["sponsor_name"],
                        rec.get("category", "general"),
                        rec["channel_id"],
                        rec["video_id"],
                        rec.get("disclosure_type", "unverified"),
                        rec["status"],
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_sponsors.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
            else:
                validate(instance=rec, schema=channel_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_channels
                    (record_id, channel_id, handle, title, subscriber_count, monetization_status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["channel_id"],
                        rec["handle"],
                        rec.get("title", ""),
                        rec.get("subscriber_count", 0),
                        rec.get("monetization_status", "unknown"),
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_channels.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn.commit()

    # Export summary CSV
    rows = conn.execute("SELECT * FROM sponsor_channel_summary").fetchall()
    with open(STORE_DIR / "sponsor_channel_summary.csv", "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["handle", "channel_id", "total_sponsorships", "active_deals"])
        writer.writerows(rows)

    conn.close()
    write_manifest(STORE_DIR)


if __name__ == "__main__":
    run_ingestion()
.PHONY: ingest verify-manifest lock-staging test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

verify-manifest:
	cd data/store && sha256sum -c MANIFEST.sha256

lock-staging:
	chmod -R a-w data/staging

test:
	pytest -v
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   └── governance_credentials.schema.json   # NEW: Master keys, badges, permissions, licenses
├── pipelines/
│   └── ingest_yt_sponsors.py                # Routes & deduplicates all 4 entity domains
├── tests/
│   ├── test_yt_sponsor_hub.py
│   └── test_governance_credentials.py       # NEW: Schema, view, and tamper tests
└── data/store/
    ├── adpbetty_yt_monitor.db
    ├── governance_credentials.jsonl
    ├── governance_domain_summary.csv
    └── MANIFEST.sha256
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/governance_credentials.schema.json",
  "title": "GovernanceCredentialRecord",
  "type": "object",
  "required": [
    "record_id",
    "credential_id",
    "credential_category",
    "subject_id",
    "subject_domain",
    "grant_code",
    "issuer",
    "status",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "credential_id": { "type": "string", "minLength": 1 },
    "credential_category": {
      "type": "string",
      "enum": ["master_key", "badge", "permission", "license"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": ["youtube_channel", "youtube_sponsor", "hollywood_entertainment", "system_operator"]
    },
    "grant_code": { "type": "string", "minLength": 1 },
    "key_fingerprint_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "scope": { "type": "string" },
    "issuer": { "type": "string", "minLength": 1 },
    "expires_at": { "type": "string" },
    "status": {
      "type": "string",
      "enum": ["active", "pending", "suspended", "revoked", "expired"]
    },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "allOf": [
    {
      "if": {
        "properties": { "credential_category": { "const": "master_key" } }
      },
      "then": {
        "required": ["key_fingerprint_sha256"]
      }
    }
  ],
  "additionalProperties": false
}
CREATE TABLE IF NOT EXISTS governance_credentials (
    record_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    credential_category TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    grant_code TEXT NOT NULL,
    key_fingerprint_sha256 TEXT,
    scope TEXT,
    issuer TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS governance_domain_summary AS
SELECT
    subject_domain,
    credential_category,
    COUNT(record_id) AS total_credentials,
    SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count,
    SUM(CASE WHEN status IN ('revoked', 'suspended', 'expired') THEN 1 ELSE 0 END) AS inactive_count
FROM governance_credentials
GROUP BY subject_domain, credential_category;
[
  {
    "credential_id": "MK-ADPBETTY-ROOT-01",
    "credential_category": "master_key",
    "subject_id": "re1Lucky365",
    "subject_domain": "system_operator",
    "grant_code": "MASTER_SIGNING_AUTHORITY",
    "key_fingerprint_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scope": "manifest_sign_and_lock",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  },
  {
    "credential_id": "BDG-YT-PARTNER-01",
    "credential_category": "badge",
    "subject_id": "UC_TEST_001",
    "subject_domain": "youtube_channel",
    "grant_code": "VERIFIED_OFFICIAL_CHANNEL",
    "scope": "youtube_partner_program",
    "issuer": "YouTube-Trust-Verification",
    "status": "active"
  },
  {
    "credential_id": "PRM-SPONSOR-DISCLOSE-01",
    "credential_category": "permission",
    "subject_id": "SP_STUDIO_99",
    "subject_domain": "youtube_sponsor",
    "grant_code": "PAID_PROMOTION_PLACEMENT_OK",
    "scope": "video_sponsorship_integration",
    "issuer": "FTC-Disclosure-Compliance",
    "status": "active"
  },
  {
    "credential_id": "LIC-HW-SYNC-2026-01",
    "credential_category": "license",
    "subject_id": "HW_FILM_2026_01",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "GLOBAL_TRAILER_SYNC_AND_CLIP_RIGHTS",
    "scope": "theatrical_and_digital_promo",
    "issuer": "Apex-Pictures-Legal",
    "expires_at": "2027-12-31T23:59:59Z",
    "status": "active"
  }
]
            elif "credential_id" in rec and "credential_category" in rec:
                validate(instance=rec, schema=governance_schema)
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO governance_credentials
                        (record_id, credential_id, credential_category, subject_id, subject_domain,
                         grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status,
                         pipeline_tag, ingested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["record_id"],
                            rec["credential_id"],
                            rec["credential_category"],
                            rec["subject_id"],
                            rec["subject_domain"],
                            rec["grant_code"],
docker run --rm \
  --
mkdir -p ~/adpbetty-workspace && cd ~/adpbetty-workspace

for repo in sovereign-global-law-hub yt-sponsor-monitor-hub ldaputils Brandy-lynn-snyder-studio; do
  if [ ! -d "$repo/.git" ]; then
    git clone "https://github.com/re1Lucky365/${repo}.git"
  else
    git -C "$repo" fetch --all --prune && git -C "$repo" reset --hard origin/main && git -C "$repo" clean -fd
  fi
done
keys-badges-permissions-license.mdscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]

        for rec in records:
            rec.setdefault("pipeline_tag", "adpBetty")
            rec["ingested_at"] = now_iso
            rec["record_id"] = canonical_sha256(rec)

            if "sponsor_id" in rec:
                validate(instance=rec, schema=sponsor_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_sponsors
                    (record_id, sponsor_id, sponsor_name, category, channel_id, video_id, disclosure_type, status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["sponsor_id"],
                        rec["sponsor_name"],
                        rec.get("category", "general"),
                        rec["channel_id"],
                        rec["video_id"],
                        rec.get("disclosure_type", "unverified"),
                        rec["status"],
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_sponsors.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
            else:
                validate(instance=rec, schema=channel_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_channels
                    (record_id, channel_id, handle, title, subscriber_count, monetization_status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["channel_id"],
                        rec["handle"],
                        rec.get("title", ""),
                        rec.get("subscriber_count", 0),
                        rec.get("monetization_status", "unknown"),
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_channels.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn.commit()

    # Export summary CSV
    rows = conn.execute("SELECT * FROM sponsor_channel_summary").fetchall()
    with open(STORE_DIR / "sponsor_channel_summary.csv", "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["handle", "channel_id", "total_sponsorships", "active_deals"])
        writer.writerows(rows)

    conn.close()
    write_manifest(STORE_DIR)


if __name__ == "__main__":
    run_ingestion()
.PHONY: ingest verify-manifest lock-staging test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

verify-manifest:
	cd data/store && sha256sum -c MANIFEST.sha256

lock-staging:
	chmod -R a-w data/staging

test:
	pytest -v
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   └── governance_credentials.schema.json   # NEW: Master keys, badges, permissions, licenses
├── pipelines/
│   └── ingest_yt_sponsors.py                # Routes & deduplicates all 4 entity domains
├── tests/
│   ├── test_yt_sponsor_hub.py
│   └── test_governance_credentials.py       # NEW: Schema, view, and tamper tests
└── data/store/
    ├── adpbetty_yt_monitor.db
    ├── governance_credentials.jsonl
    ├── governance_domain_summary.csv
    └── MANIFEST.sha256
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/governance_credentials.schema.json",
  "title": "GovernanceCredentialRecord",
  "type": "object",
  "required": [
    "record_id",
    "credential_id",
    "credential_category",
    "subject_id",
    "subject_domain",
    "grant_code",
    "issuer",
    "status",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "credential_id": { "type": "string", "minLength": 1 },
    "credential_category": {
      "type": "string",
      "enum": ["master_key", "badge", "permission", "license"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": ["youtube_channel", "youtube_sponsor", "hollywood_entertainment", "system_operator"]
    },
    "grant_code": { "type": "string", "minLength": 1 },
    "key_fingerprint_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "scope": { "type": "string" },
    "issuer": { "type": "string", "minLength": 1 },
    "expires_at": { "type": "string" },
    "status": {
      "type": "string",
      "enum": ["active", "pending", "suspended", "revoked", "expired"]
    },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "allOf": [
    {
      "if": {
        "properties": { "credential_category": { "const": "master_key" } }
      },
      "then": {
        "required": ["key_fingerprint_sha256"]
      }
    }
  ],
  "additionalProperties": false
}
CREATE TABLE IF NOT EXISTS governance_credentials (
    record_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    credential_category TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    grant_code TEXT NOT NULL,
    key_fingerprint_sha256 TEXT,
    scope TEXT,
    issuer TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS governance_domain_summary AS
SELECT
    subject_domain,
    credential_category,
    COUNT(record_id) AS total_credentials,
    SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count,
    SUM(CASE WHEN status IN ('revoked', 'suspended', 'expired') THEN 1 ELSE 0 END) AS inactive_count
FROM governance_credentials
GROUP BY subject_domain, credential_category;
[
  {
    "credential_id": "MK-ADPBETTY-ROOT-01",
    "credential_category": "master_key",
    "subject_id": "re1Lucky365",
    "subject_domain": "system_operator",
    "grant_code": "MASTER_SIGNING_AUTHORITY",
    "key_fingerprint_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scope": "manifest_sign_and_lock",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  },
  {
    "credential_id": "BDG-YT-PARTNER-01",
    "credential_category": "badge",
    "subject_id": "UC_TEST_001",
    "subject_domain": "youtube_channel",
    "grant_code": "VERIFIED_OFFICIAL_CHANNEL",
    "scope": "youtube_partner_program",
    "issuer": "YouTube-Trust-Verification",
    "status": "active"
  },
  {
    "credential_id": "PRM-SPONSOR-DISCLOSE-01",
    "credential_category": "permission",
    "subject_id": "SP_STUDIO_99",
    "subject_domain": "youtube_sponsor",
    "grant_code": "PAID_PROMOTION_PLACEMENT_OK",
    "scope": "video_sponsorship_integration",
    "issuer": "FTC-Disclosure-Compliance",
    "status": "active"
  },
  {
    "credential_id": "LIC-HW-SYNC-2026-01",
    "credential_category": "license",
    "subject_id": "HW_FILM_2026_01",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "GLOBAL_TRAILER_SYNC_AND_CLIP_RIGHTS",
    "scope": "theatrical_and_digital_promo",
    "issuer": "Apex-Pictures-Legal",
    "expires_at": "2027-12-31T23:59:59Z",
    "status": "active"
  }
]
            elif "credential_id" in rec and "credential_category" in rec:
                validate(instance=rec, schema=governance_schema)
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO governance_credentials
                        (record_id, credential_id, credential_category, subject_id, subject_domain,
                         grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status,
                         pipeline_tag, ingested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["record_id"],
                            rec["credential_id"],
                            rec["credential_category"],
                            rec["subject_id"],
                            rec["subject_domain"],
                            rec["grant_code"],
                      
import csv
import hashlib
import json
from pathlib import Path


def canonical_hash(payload: dict) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def run_pipeline(input_dir: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    seen_ids: set[str] = set()
    accepted: list[dict] = []
    skipped_duplicates = 0

    for path in sorted(input_dir.glob("*.jsonl")):
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                rec_id = record.get("record_id") or canonical_hash(record)
                if rec_id in seen_ids:
                    skipped_duplicates += 1
                    continue
                seen_ids.add(rec_id)
                record["record_id"] = rec_id
                accepted.append(record)

    jsonl_out = out_dir / "dedup_records.jsonl"
    with jsonl_out.open("w", encoding="utf-8") as out_fh:
        for rec in accepted:
            out_fh.write(json.dumps(rec, sort_keys=True) + "\n")

    csv_out = out_dir / "summary.csv"
    with csv_out.open("w", newline="", encoding="utf-8") as csv_fh:
        writer = csv.writer(csv_fh)
        writer.writerow(["accepted_count", "skipped_duplicates"])
        writer.writerow([len(accepted), skipped_duplicates])

    manifest_lines = []
    for artifact in (jsonl_out, csv_out):
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}  {artifact.name}")

    (out_dir / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_pipeline(Path("inbox"), Path("out"))
0adpBetty/
├── config/
│   └── egress-policy.yaml          # Deny outbound traffic except approved endpoints
├── schemas/
│   └── record.schema.json          # JSON Schema for incoming records
├── pipeline/
│   ├── ingest_dedup.py             # SHA-256 record_id dedup -> JSONL, CSV, SQLite
│   └── verify_manifest.py          # Verify MANIFEST.sha256 checksums
├── tests/
│   └── test_ingest_dedup.py        # Duplicate, schema, and hash tampering tests
├── Makefile                        # Clean, test, lint, and manifest targets
└── .github/workflows/ci.yml        # Automated lint, test, and secret checks
# View commit metadata, signature status, and changed/deleted file list
git log --show-signature --stat -n 1

# Inspect the 46 removed lines on the modified file
git show --stat --patch HEAD
🔄 **Synced 1 commit from GitHub**

**Commits:** 'Revert reviewed branch file changes' by re1Lucky365
**Files:** 1 changed (+0 -46), 1 deletedWe already had everything written in my GitHub I need to rebuild everything under adpBettyHow do I prove that I am the rightfull owner I cannot process or interact with the explicit adult URL pasted inside your message.
For the script, checksum verification, and read-only One-Way-In / No-Way-Out drop commands you pasted: your paste duplicated the script block, verification block, and environment variables, and put the chmod -R a-w "$OUT_DIR" and export OUT_DIR=... lines after the export script rather than before it.
Here is the clean, non-duplicated execution sequence for re1Lucky365 (sovereign-global-law-hub and yt-sponsor-monitor-hub):REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OWNER="${GITHUB_OWNER:-re1Lucky365}"OWNER="${GITHUB_OWNER:-re1Lucky365}"REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")GOVERNANCE_MANIFEST.sha256.sigexport OUT_DIR="/home/re1Lucky365/yt-sponsor-monitor-hub/inbox/governance_drop_$(date -u +%Y%m%dT%H%M%SZ)"
export SIGN_MODE="ssh"
./scripts/export_signed_governance_manifest.sh
chmod -R a-w "$OUT_DIR"
manifest.sh(
  cd "$OUT_DIR"
  sha256sum -c GOVERNANCE_MANIFEST.sha256
  ssh-keygen -Y verify -f ~/.ssh/allowed_signers -I "re1Lucky365" -n "governance-manifest" -s GOVERNANCE_MANIFEST.sha256.sig < GOVERNANCE_MANIFEST.sha256
)
unshare --net make verify-all
keys-badges-permissions-license.mduserra.pyscra-userra-mla-reference.mdfrom __future__ import annotations

import csv
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

MILITARY_CSV = REPO_ROOT / "staging" / "us-military" / "scra_userra_tracking_manifest.csv"
MILITARY_DOC = REPO_ROOT / "docs" / "us-military" / "scra-userra-mla-reference.md"

GOVERNANCE_CSV = REPO_ROOT / "staging" / "security" / "keys_badges_permissions_license_manifest.csv"
GOVERNANCE_DOC = REPO_ROOT / "docs" / "security" / "keys-badges-permissions-license.md"


def test_military_reference_doc_contains_all_manifest_rule_ids() -> None:
    doc_text = MILITARY_DOC.read_text(encoding="utf-8")
    with MILITARY_CSV.open("r", encoding="utf-8", newline="") as handle:
        rule_ids = [row["rule_id"].strip() for row in csv.DictReader(handle)]

    assert rule_ids, "Expected at least one rule_id in military staging CSV"
    missing = [rid for rid in rule_ids if rid not in doc_text]
    assert not missing, f"Rule IDs missing from {MILITARY_DOC.name}: {missing}"


def test_governance_reference_doc_contains_all_manifest_artifact_ids() -> None:
    doc_text = GOVERNANCE_DOC.read_text(encoding="utf-8")
    with GOVERNANCE_CSV.open("r", encoding="utf-8", newline="") as handle:
        artifact_ids = [row["artifact_id"].strip() for row in csv.DictReader(handle)]

    assert artifact_ids, "Expected at least one artifact_id in governance staging CSV"
    missing = [aid for aid in artifact_ids if aid not in doc_text]
    assert not missing, f"Artifact IDs missing from {GOVERNANCE_DOC.name}: {missing}"
scra-userra-mla-reference.md
SHELL := /usr/bin/env bash
PYTHON := python3
STORE_BASE := /tmp/sovereign_law_hub_verify

.PHONY: test validate-staging-rows verify-docs-sync ingest-military ingest-governance verify-invariants verify-all lock-staging clean

validate-staging-rows:
	pytest -v pipelines/test_staging_schema_rows.py

verify-docs-sync:
	pytest -v pipelines/test_docs_manifest_sync.py

test: validate-staging-rows verify-docs-sync
	pytest -v \
		pipelines/test_ingest_scra_userra.py \
		pipelines/test_ingest_governance_artifacts.py \
		pipelines/test_check_governance_invariants.py

ingest-military: validate-staging-rows
	$(PYTHON) pipelines/ingest_scra_userra.py \
		--staging-csv staging/us-military/scra_userra_tracking_manifest.csv \
		--schema schemas/us-military-statutory-record.schema.json \
		--out-dir $(STORE_BASE)/military
	(cd $(STORE_BASE)/military && sha256sum -c MANIFEST.sha256)

ingest-governance: validate-staging-rows
	$(PYTHON) pipelines/ingest_governance_artifacts.py \
		--staging-csv staging/security/keys_badges_permissions_license_manifest.csv \
		--schema schemas/key-badge-permission-license.schema.json \
		--out-dir $(STORE_BASE)/governance
	(cd $(STORE_BASE)/governance && sha256sum -c MANIFEST.sha256)

verify-invariants: ingest-governance
	$(PYTHON) pipelines/check_governance_invariants.py \
		--jsonl $(STORE_BASE)/governance/governance_artifacts.jsonl \
		--repo-root .

verify-all: test ingest-military verify-invariants
	sqlite3 -header -column $(STORE_BASE)/governance/governance_hub.sqlite "SELECT * FROM governance_domain_summary;"
	sqlite3 -header -column $(STORE_BASE)/military/military_law_hub.sqlite "SELECT * FROM rules_by_statute;"

lock-staging:
	chmod -R u=rx,go=rx staging/
	find staging/ -type f -exec chmod 0444 {} +

clean:
	rm -rf $(STORE_BASE)
name: Sovereign Global Law Hub CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  validate-pipelines-and-invariants:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Set up Python 3.12
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install dependencies
        run: python -m pip install --upgrade pip jsonschema pytest

      - name: Verify docs and staging CSV alignment
        run: make verify-docs-sync

      - name: Run full test suite, SQLite views, and invariant checks
        run: make verify-all
3.1
# 1. Check doc-to-manifest sync and row-level schema compliance
make verify-docs-sync
make validate-staging-rows

# 2. Run full verification pipeline and SQLite view summaries
make verify-all

# 3. Lock staging inputs read-only and seal offline bundle + SHA-256 digest
make lock-staging
bash scripts/seal_law_hub_bundle.sh
bundle.sh
DOC.nameREADME.mdyt-sponsor-monitor-hub/
├── .github/
│   └── workflows/
│       └── ci-monitor-pipeline.yml
├── config/
│   └── one_way_egress_policy.yaml
├── schemas/
│   ├── youtube_channel.schema.json
│   └── youtube_sponsor.schema.json
├── pipelines/
│   └── ingest_yt_sponsors.py
├── tests/
│   └── test_yt_sponsor_pipeline.py
├── data/
│   ├── staging/          # Read-only drop zone (One-Way-In)
│   └── store/            # Append-only SQLite, JSONL, MANIFEST.sha256
├── Makefile
└── README.md
ci-monitor-pipeline.ymlone_way_egress_policy.yamltest_yt_sponsor_pipeline.pypipeline_id: "adpBetty-global-yt-sponsor-monitor"
owner: "re1Lucky365"
architecture_mode: "one_way_in_no_way_out"
default_effect: "deny"

ingress:
  zone: "VLAN_20_WORKLOADS"
  allowed_sources:
    - "youtube_data_api_v3"
    - "sponsor_disclosure_feeds"
    - "adpbetty_telemetry_stream"
  validation_required: true
  deduplication: "sha256_canonical"

storage_boundary:
  zone: "VLAN_30_BACKUP"
  write_mode: "append_only"
  egress_permitted: false
  external_network_access: "blocked"
  integrity_verification: "MANIFEST.sha256"
  retention_policy: "immutable_ledger"
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_channel.schema.json",
  "title": "YouTubeChannelRecord",
  "type": "object",
  "required": ["record_id", "channel_id", "handle", "platform", "pipeline_tag", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "handle": { "type": "string", "pattern": "^@[a-zA-Z0-9._-]+$" },
    "title": { "type": "string", "minLength": 1 },
    "platform": { "type": "string", "const": "youtube" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "subscriber_count": { "type": "integer", "minimum": 0 },
    "video_count": { "type": "integer", "minimum": 0 },
    "monetization_status": { "type": "string", "enum": ["active", "limited", "demonetized", "unknown"] },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/youtube_sponsor.schema.json",
  "title": "YouTubeSponsorRecord",
  "type": "object",
  "required": ["record_id", "sponsor_id", "sponsor_name", "channel_id", "video_id", "pipeline_tag", "status", "ingested_at"],
  "additionalProperties": false,
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "sponsor_id": { "type": "string", "minLength": 3 },
    "sponsor_name": { "type": "string", "minLength": 1 },
    "category": { "type": "string" },
    "channel_id": { "type": "string", "pattern": "^UC[a-zA-Z0-9_-]{22}$" },
    "video_id": { "type": "string", "pattern": "^[a-zA-Z0-9_-]{11}$" },
    "disclosure_type": { "type": "string", "enum": ["paid_promotion", "affiliate", "brand_deal", "unverified"] },
    "deliverable_url": { "type": "string", "format": "uri" },
    "status": { "type": "string", "enum": ["active", "pending", "completed", "flagged"] },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  }
}
#!/usr/bin/env python3
"""One-Way-In / No-Way-Out YouTube Channel & Sponsor Pipeline (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

BASE_DIR = Path(__file__).resolve().parent.parent
SCHEMA_DIR = BASE_DIR / "schemas"
STAGING_DIR = BASE_DIR / "data" / "staging"
STORE_DIR = BASE_DIR / "data" / "store"


def canonical_sha256(payload: dict) -> str:
    clean = {k: v for k, v in payload.items() if k not in ("record_id", "ingested_at")}
    raw = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def load_schema(name: str) -> dict:
    with open(SCHEMA_DIR / name, "r", encoding="utf-8") as f:
        return json.load(f)


def init_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS youtube_channels (
            record_id TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL,
            handle TEXT NOT NULL,
            title TEXT,
            subscriber_count INTEGER,
            monetization_status TEXT,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS youtube_sponsors (
            record_id TEXT PRIMARY KEY,
            sponsor_id TEXT NOT NULL,
            sponsor_name TEXT NOT NULL,
            category TEXT,
            channel_id TEXT NOT NULL,
            video_id TEXT NOT NULL,
            disclosure_type TEXT,
            status TEXT NOT NULL,
            pipeline_tag TEXT NOT NULL,
            ingested_at TEXT NOT NULL
        );

        CREATE VIEW IF NOT EXISTS sponsor_channel_summary AS
        SELECT
            c.handle,
            c.channel_id,
            COUNT(s.record_id) AS total_sponsorships,
            SUM(CASE WHEN s.status = 'active' THEN 1 ELSE 0 END) AS active_deals
        FROM youtube_channels c
        LEFT JOIN youtube_sponsors s ON c.channel_id = s.channel_id
        GROUP BY c.channel_id, c.handle;
        """
    )
    return conn


def write_manifest(store_dir: Path) -> None:
    manifest_path = store_dir / "MANIFEST.sha256"
    lines = []
    for file_path in sorted(store_dir.iterdir()):
        if file_path.is_file() and file_path.name != "MANIFEST.sha256":
            digest = hashlib.sha256(file_path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {file_path.name}")
    manifest_path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def run_ingestion() -> None:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    STAGING_DIR.mkdir(parents=True, exist_ok=True)

    channel_schema = load_schema("youtube_channel.schema.json")
    sponsor_schema = load_schema("youtube_sponsor.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")

    now_iso = datetime.now(timezone.utc).isoformat()

    for json_file in sorted(STAGING_DIR.glob("*.json")):
        records = json.loads(json_file.read_text(encoding="utf-8"))
        if isinstance(records, dict):
            records = [records]

        for rec in records:
            rec.setdefault("pipeline_tag", "adpBetty")
            rec["ingested_at"] = now_iso
            rec["record_id"] = canonical_sha256(rec)

            if "sponsor_id" in rec:
                validate(instance=rec, schema=sponsor_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_sponsors
                    (record_id, sponsor_id, sponsor_name, category, channel_id, video_id, disclosure_type, status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["sponsor_id"],
                        rec["sponsor_name"],
                        rec.get("category", "general"),
                        rec["channel_id"],
                        rec["video_id"],
                        rec.get("disclosure_type", "unverified"),
                        rec["status"],
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_sponsors.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")
            else:
                validate(instance=rec, schema=channel_schema)
                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO youtube_channels
                    (record_id, channel_id, handle, title, subscriber_count, monetization_status, pipeline_tag, ingested_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["record_id"],
                        rec["channel_id"],
                        rec["handle"],
                        rec.get("title", ""),
                        rec.get("subscriber_count", 0),
                        rec.get("monetization_status", "unknown"),
                        rec["pipeline_tag"],
                        rec["ingested_at"],
                    ),
                )
                if cur.rowcount:
                    with open(STORE_DIR / "youtube_channels.jsonl", "a", encoding="utf-8") as jf:
                        jf.write(json.dumps(rec, sort_keys=True) + "\n")

    conn.commit()

    # Export summary CSV
    rows = conn.execute("SELECT * FROM sponsor_channel_summary").fetchall()
    with open(STORE_DIR / "sponsor_channel_summary.csv", "w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["handle", "channel_id", "total_sponsorships", "active_deals"])
        writer.writerows(rows)

    conn.close()
    write_manifest(STORE_DIR)


if __name__ == "__main__":
    run_ingestion()
.PHONY: ingest verify-manifest lock-staging test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

verify-manifest:
	cd data/store && sha256sum -c MANIFEST.sha256

lock-staging:
	chmod -R a-w data/staging

test:
	pytest -v
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   └── governance_credentials.schema.json   # NEW: Master keys, badges, permissions, licenses
├── pipelines/
│   └── ingest_yt_sponsors.py                # Routes & deduplicates all 4 entity domains
├── tests/
│   ├── test_yt_sponsor_hub.py
│   └── test_governance_credentials.py       # NEW: Schema, view, and tamper tests
└── data/store/
    ├── adpbetty_yt_monitor.db
    ├── governance_credentials.jsonl
    ├── governance_domain_summary.csv
    └── MANIFEST.sha256
CREATE TABLE IF NOT EXISTS governance_credentials (
    record_id TEXT PRIMARY KEY,
    credential_id TEXT NOT NULL,
    credential_category TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    grant_code TEXT NOT NULL,
    key_fingerprint_sha256 TEXT,
    scope TEXT,
    issuer TEXT NOT NULL,
    expires_at TEXT,
    status TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS governance_domain_summary AS
SELECT
    subject_domain,
    credential_category,
    COUNT(record_id) AS total_credentials,
    SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END) AS active_count,
    SUM(CASE WHEN status IN ('revoked', 'suspended', 'expired') THEN 1 ELSE 0 END) AS inactive_count
FROM governance_credentials
GROUP BY subject_domain, credential_category;
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/governance_credentials.schema.json",
  "title": "GovernanceCredentialRecord",
  "type": "object",
  "required": [
    "record_id",
    "credential_id",
    "credential_category",
    "subject_id",
    "subject_domain",
    "grant_code",
    "issuer",
    "status",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "credential_id": { "type": "string", "minLength": 1 },
    "credential_category": {
      "type": "string",
      "enum": ["master_key", "badge", "permission", "license"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": ["youtube_channel", "youtube_sponsor", "hollywood_entertainment", "system_operator"]
    },
    "grant_code": { "type": "string", "minLength": 1 },
    "key_fingerprint_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "scope": { "type": "string" },
    "issuer": { "type": "string", "minLength": 1 },
    "expires_at": { "type": "string" },
    "status": {
      "type": "string",
      "enum": ["active", "pending", "suspended", "revoked", "expired"]
    },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "allOf": [
    {
      "if": {
        "properties": { "credential_category": { "const": "master_key" } }
      },
      "then": {
        "required": ["key_fingerprint_sha256"]
      }
    }
  ],
  "additionalProperties": false
}
[
  {
    "credential_id": "MK-ADPBETTY-ROOT-01",
    "credential_category": "master_key",
    "subject_id": "re1Lucky365",
    "subject_domain": "system_operator",
    "grant_code": "MASTER_SIGNING_AUTHORITY",
    "key_fingerprint_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "scope": "manifest_sign_and_lock",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  },
  {
    "credential_id": "BDG-YT-PARTNER-01",
    "credential_category": "badge",
    "subject_id": "UC_TEST_001",
    "subject_domain": "youtube_channel",
    "grant_code": "VERIFIED_OFFICIAL_CHANNEL",
    "scope": "youtube_partner_program",
    "issuer": "YouTube-Trust-Verification",
    "status": "active"
  },
  {
    "credential_id": "PRM-SPONSOR-DISCLOSE-01",
    "credential_category": "permission",
    "subject_id": "SP_STUDIO_99",
    "subject_domain": "youtube_sponsor",
    "grant_code": "PAID_PROMOTION_PLACEMENT_OK",
    "scope": "video_sponsorship_integration",
    "issuer": "FTC-Disclosure-Compliance",
    "status": "active"
  },
  {
    "credential_id": "LIC-HW-SYNC-2026-01",
    "credential_category": "license",
    "subject_id": "HW_FILM_2026_01",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "GLOBAL_TRAILER_SYNC_AND_CLIP_RIGHTS",
    "scope": "theatrical_and_digital_promo",
    "issuer": "Apex-Pictures-Legal",
    "expires_at": "2027-12-31T23:59:59Z",
    "status": "active"
  }
]
            elif "credential_id" in rec and "credential_category" in rec:
                validate(instance=rec, schema=governance_schema)
                with conn:
                    cur = conn.execute(
                        """
                        INSERT OR IGNORE INTO governance_credentials
                        (record_id, credential_id, credential_category, subject_id, subject_domain,
                         grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status,
                         pipeline_tag, ingested_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            rec["record_id"],
                            rec["credential_id"],
                            rec["credential_category"],
                            rec["subject_id"],
                            rec["subject_domain"],
                            rec["grant_code"],
                            rec.get("key_fingerprint_sha256", ""),
                            rec.get("scope", "read_only"),
                            rec["issuer"],
                            rec.get("expires_at", ""),
                            rec["status"],
                            rec["pipeline_tag"],
                            rec["ingested_at"],
                        ),
                    )
                if cur.rowcount == 1:
                    append_jsonl(STORE_DIR / "governance_credentials.jsonl", rec)
                    inserted_total += 1
2027-12-31T23:59:59Zimport json
import sqlite3
from pathlib import Path
import pytest
from jsonschema import ValidationError
import pipelines.ingest_yt_sponsors as pipeline


@pytest.fixture
def isolated_gov_hub(tmp_path, monkeypatch):
    schemas_dir = tmp_path / "schemas"
    staging_dir = tmp_path / "data" / "staging"
    store_dir = tmp_path / "data" / "store"
    schemas_dir.mkdir(parents=True)
    staging_dir.mkdir(parents=True)
    store_dir.mkdir(parents=True)

    real_schemas = Path(__file__).resolve().parent.parent / "schemas"
    for schema_file in real_schemas.glob("*.json"):
        (schemas_dir / schema_file.name).write_text(
            schema_file.read_text(encoding="utf-8"), encoding="utf-8"
        )

    monkeypatch.setattr(pipeline, "SCHEMA_DIR", schemas_dir)
    monkeypatch.setattr(pipeline, "STAGING_DIR", staging_dir)
    monkeypatch.setattr(pipeline, "STORE_DIR", store_dir)
    return staging_dir, store_dir


def test_master_keys_badges_permissions_licenses_ingestion(isolated_gov_hub):
    staging_dir, store_dir = isolated_gov_hub
    records = [
        {
            "credential_id": "MK-01",
            "credential_category": "master_key",
            "subject_id": "re1Lucky365",
            "subject_domain": "system_operator",
            "grant_code": "ROOT_SEAL",
            "key_fingerprint_sha256": "a" * 64,
            "issuer": "adpBetty",
            "status": "active",
        },
        {
            "credential_id": "BDG-01",
            "credential_category": "badge",
            "subject_id": "UC_001",
            "subject_domain": "youtube_channel",
            "grant_code": "VERIFIED_CREATOR",
            "issuer": "YouTube",
            "status": "active",
        },
        {
            "credential_id": "PRM-01",
            "credential_category": "permission",
            "subject_id": "SP_001",
            "subject_domain": "youtube_sponsor",
            "grant_code": "CAMPAIGN_PUBLISH",
            "issuer": "BrandCompliance",
            "status": "active",
        },
        {
            "credential_id": "LIC-01",
            "credential_category": "license",
            "subject_id": "HW_001",
            "subject_domain": "hollywood_entertainment",
            "grant_code": "MASTER_SYNC_RIGHTS",
            "issuer": "StudioLegal",
            "status": "active",
        },
    ]
    (staging_dir / "gov.json").write_text(json.dumps(records), encoding="utf-8")

    pipeline.run_ingestion()
    pipeline.run_ingestion()  # Verify idempotency

    conn = sqlite3.connect(store_dir / "adpbetty_yt_monitor.db")
    summary = conn.execute("SELECT * FROM governance_domain_summary").fetchall()
    conn.close()

    assert len(summary) == 4
    jsonl_lines = (store_dir / "governance_credentials.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(jsonl_lines) == 4


def test_master_key_requires_sha256_fingerprint(isolated_gov_hub):
    staging_dir, _ = isolated_gov_hub
    invalid_mk = {
        "credential_id": "MK-MISSING-FP",
        "credential_category": "master_key",
        "subject_id": "re1Lucky365",
        "subject_domain": "system_operator",
        "grant_code": "ROOT_SEAL",
        "issuer": "adpBetty",
        "status": "active",
    }
    (staging_dir / "bad_mk.json").write_text(json.dumps(invalid_mk), encoding="utf-8")

    with pytest.raises(ValidationError):
        pipeline.run_ingestion()
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   ├── governance_credentials.schema.json
│   └── truth_finder_audit.schema.json          # NEW: All-in-One Truth Finder ("Catch Them All in the Act")
├── pipelines/
│   ├── ingest_yt_sponsors.py                   # Routes all 5 domains atomically
│   └── truth_finder_audit.py                   # NEW: Cross-domain contradiction, spoofing & unauthorized-act detector
├── tests/
│   ├── test_yt_sponsor_hub.py
│   ├── test_governance_credentials.py
│   └── test_truth_finder_audit.py              # NEW: Forensic detection & tamper tests
├── data/store/
│   ├── adpbetty_yt_monitor.db
│   ├── truth_finder_findings.jsonl
│   ├── truth_finder_forensic_report.csv
│   └── MANIFEST.sha256
└── Makefile
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/truth_finder_audit.schema.json",
  "title": "TruthFinderAuditRecord",
  "type": "object",
  "required": [
    "record_id",
    "finding_id",
    "rule_code",
    "severity",
    "subject_id",
    "subject_domain",
    "evidence_hash_sha256",
    "verdict",
    "detected_act",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "finding_id": { "type": "string", "minLength": 1 },
    "rule_code": {
      "type": "string",
      "enum": [
        "UNLICENSED_HOLLYWOOD_TIE_IN",
        "REVOKED_OR_EXPIRED_CREDENTIAL_IN_USE",
        "UNVERIFIED_SPONSOR_DISCLOSURE",
        "MISSING_MASTER_KEY_ATTESTATION",
        "SHADOW_CHANNEL_IMPERSONATION",
        "PERMISSION_SCOPE_ESCALATION"
      ]
    },
    "severity": {
      "type": "string",
      "enum": ["critical", "high", "medium", "low"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": [
        "youtube_channel",
        "youtube_sponsor",
        "hollywood_entertainment",
        "governance_credentials",
        "system_operator"
      ]
    },
    "related_credential_id": { "type": "string" },
    "evidence_hash_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "verdict": {
      "type": "string",
      "enum": ["CAUGHT_IN_THE_ACT", "VERIFIED_CLEAN", "QUARANTINED"]
    },
    "detected_act": { "type": "string", "minLength": 1 },
    "classification_tier": { "type": "string", "const": "TOP_SECRET_TIER_4" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "additionalProperties": false
}
CREATE TABLE IF NOT EXISTS truth_finder_findings (
    record_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    related_credential_id TEXT,
    evidence_hash_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detected_act TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS truth_finder_caught_in_the_act AS
SELECT
    f.finding_id,
    f.rule_code,
    f.severity,
    f.subject_domain,
    f.subject_id,
    f.related_credential_id,
    f.verdict,
    f.detected_act,
    f.evidence_hash_sha256,
    g.credential_category,
    g.grant_code,
    g.status AS credential_status,
    f.ingested_at
FROM truth_finder_findings f
LEFT JOIN governance_credentials g
    ON f.related_credential_id = g.credential_id
WHERE f.verdict = 'CAUGHT_IN_THE_ACT';
#!/usr/bin/env python3
"""All-in-One Truth Finder ('Catch Them All in the Act') Forensic Engine (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

from pipelines.ingest_yt_sponsors import (
    STORE_DIR,
    append_jsonl,
    canonical_sha256,
    init_db,
    load_schema,
    write_manifest,
)


def evidence_digest(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_truth_finder() -> int:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    truth_schema = load_schema("truth_finder_audit.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")
    now_iso = datetime.now(timezone.utc).isoformat()

    # Load active governance credentials indexed by (subject_id, credential_category)
    active_creds: dict[tuple[str, str], list[dict]] = {}
    all_creds: dict[str, dict] = {}
    for row in conn.execute(
        """
        SELECT credential_id, credential_category, subject_id, subject_domain,
               grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status
        FROM governance_credentials
        """
    ).fetchall():
        cred = {
            "credential_id": row[0],
            "credential_category": row[1],
            "subject_id": row[2],
            "subject_domain": row[3],
            "grant_code": row[4],
            "key_fingerprint_sha256": row[5],
            "scope": row[6],
            "issuer": row[7],
            "expires_at": row[8],
            "status": row[9],
        }
        all_creds[cred["credential_id"]] = cred
        if cred["status"] == "active":
            active_creds.setdefault((cred["subject_id"], cred["credential_category"]), []).append(cred)

    candidates: list[dict] = []

    # Rule 1: Catch Hollywood active campaigns lacking an active license
    for entity_id, entity_type, title, studio, status in conn.execute(
        "SELECT entity_id, entity_type, title_or_name, studio_or_agency, status FROM hollywood_entertainment"
    ).fetchall():
        if status == "active_campaign" and not active_creds.get((entity_id, "license")):
            candidates.append(
                {
                    "finding_id": f"TF-HW-LIC-{entity_id}",
                    "rule_code": "UNLICENSED_HOLLYWOOD_TIE_IN",
                    "severity": "critical",
                    "subject_id": entity_id,
                    "subject_domain": "hollywood_entertainment",
                    "evidence_hash_sha256": evidence_digest(
                        {"entity_id": entity_id, "title": title, "studio": studio, "status": status}
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Active Hollywood {entity_type} '{title}' ({studio}) running without an active license.",
                }
            )

    # Rule 2: Catch YouTube sponsors running active deals without disclosure or permission
    for sponsor_id, sponsor_name, channel_id, video_id, disclosure, status in conn.execute(
        "SELECT sponsor_id, sponsor_name, channel_id, video_id, disclosure_type, status FROM youtube_sponsors"
    ).fetchall():
        if status == "active" and (
            disclosure == "unverified" or not active_creds.get((sponsor_id, "permission"))
        ):
            candidates.append(
                {
                    "finding_id": f"TF-SP-PRM-{sponsor_id}-{video_id}",
                    "rule_code": "UNVERIFIED_SPONSOR_DISCLOSURE",
                    "severity": "high",
                    "subject_id": sponsor_id,
                    "subject_domain": "youtube_sponsor",
                    "evidence_hash_sha256": evidence_digest(
                        {
                            "sponsor_id": sponsor_id,
                            "video_id": video_id,
                            "disclosure": disclosure,
                            "status": status,
                        }
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Sponsor '{sponsor_name}' active on video '{video_id}' with disclosure='{disclosure}' or missing active permission.",
                }
            )

    # Rule 3: Catch partner_active YouTube channels lacking an active verification badge
    for channel_id, handle, monetization in conn.execute(
        "SELECT channel_id, handle, monetization_status FROM youtube_channels"
    ).fetchall():
        if monetization == "partner_active" and not active_creds.get((channel_id, "badge")):
            candidates.append(
                {
                    "finding_id": f"TF-CH-BDG-{channel_id}",
                    "rule_code": "SHADOW_CHANNEL_IMPERSONATION",
                    "severity": "high",
                    "subject_id": channel_id,
                    "subject_domain": "youtube_channel",
                    "evidence_hash_sha256": evidence_digest(
                        {"channel_id": channel_id, "handle": handle, "monetization": monetization}
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Channel '{handle}' ({channel_id}) claims partner_active without an active verification badge.",
                }
            )

    # Rule 4: Catch revoked/suspended/expired master keys, badges, permissions, or licenses
    for cred_id, cred in all_creds.items():
        if cred["status"] in ("revoked", "suspended", "expired"):
            candidates.append(
                {
                    "finding_id": f"TF-CRED-STAT-{cred_id}",
                    "rule_code": "REVOKED_OR_EXPIRED_CREDENTIAL_IN_USE",
                    "severity": "critical" if cred["credential_category"] == "master_key" else "medium",
                    "subject_id": cred["subject_id"],
                    "subject_domain": "governance_credentials",
                    "related_credential_id": cred_id,
                    "evidence_hash_sha256": evidence_digest(cred),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                }
            )

    inserted = 0
    for item in candidates:
        item["pipeline_tag"] = "adpBetty"
        item["ingested_at"] = now_iso
        item["record_id"] = canonical_sha256(item)
        validate(instance=item, schema=truth_schema)

        with conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO truth_finder_findings
                (record_id, finding_id, rule_code, severity, subject_id, subject_domain,
                 related_credential_id, evidence_hash_sha256, verdict, detected_act,
                 pipeline_tag, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["record_id"],
                    item["finding_id"],
                    item["rule_code"],
                    item["severity"],
                    item["subject_id"],
                    item["subject_domain"],
                    item.get("related_credential_id", ""),
                    item["evidence_hash_sha256"],
                    item["verdict"],
                    item["detected_act"],
                    item["pipeline_tag"],
                    item["ingested_at"],
                ),
            )
        if cur.rowcount == 1:
            append_jsonl(STORE_DIR / "truth_finder_findings.jsonl", item)
            inserted += 1

    report_rows = conn.execute("SELECT * FROM truth_finder_caught_in_the_act").fetchall()
    conn.close()

    report_csv = STORE_DIR / "truth_finder_forensic_report.csv"
    if inserted > 0 or not report_csv.exists():
        with open(report_csv, "w", newline="", encoding="utf-8") as cf:
            writer = csv.writer(cf)
            writer.writerow(
                [
                    "finding_id",
                    "rule_code",
                    "severity",
                    "subject_domain",
                    "subject_id",
                    "related_credential_id",
                    "verdict",
                    "detected_act",
                    "evidence_hash_sha256",
                    "credential_category",
                    "grant_code",
                    "credential_status",
                    "ingested_at",
                ]
            )
            writer.writerows(report_rows)

    write_manifest(STORE_DIR)
    return inserted


if __name__ == "__main__":
    count = run_truth_finder()
    print(f"Truth Finder audit complete. New findings sealed: {count}")
import json
import sqlite3
from pathlib import Path
import pytest
import pipelines.ingest_yt_sponsors as pipeline
import pipelines.truth_finder_audit as truth_finder


@pytest.fixture
def isolated_truth_hub(tmp_path, monkeypatch):
    schemas_dir = tmp_path / "schemas"
    staging_dir = tmp_path / "data" / "staging"
    store_dir = tmp_path / "data" / "store"
    schemas_dir.mkdir(parents=True)
    staging_dir.mkdir(parents=True)
    store_dir.mkdir(parents=True)

    real_schemas = Path(__file__).resolve().parent.parent / "schemas"
    for schema_file in real_schemas.glob("*.json"):
        (schemas_dir / schema_file.name).write_text(
            schema_file.read_text(encoding="utf-8"), encoding="utf-8"
        )

    monkeypatch.setattr(pipeline, "SCHEMA_DIR", schemas_dir)
    monkeypatch.setattr(pipeline, "STAGING_DIR", staging_dir)
    monkeypatch.setattr(pipeline, "STORE_DIR", store_dir)
    monkeypatch.setattr(truth_finder, "STORE_DIR", store_dir)
    return staging_dir, store_dir


def test_truth_finder_catches_unlicensed_and_revoked_acts(isolated_truth_hub):
    staging_dir, store_dir = isolated_truth_hub

    payload = [
        {
            "channel_id": "UC_ROGUE_01",
            "handle": "@RogueMovieLeaks",
            "monetization_status": "partner_active",
        },
        {
            "sponsor_id": "SP_UNVERIFIED_01",
            "sponsor_name": "ShadowPromo LLC",
            "channel_id": "UC_ROGUE_01",
            "video_id": "VID_999",
            "disclosure_type": "unverified",
            "status": "active",
        },
        {
            "entity_id": "HW_UNLICENSED_01",
            "entity_type": "production",
            "title_or_name": "Operation Blackout",
            "studio_or_agency": "Mirage Films",
            "linked_channel_id": "UC_ROGUE_01",
            "linked_sponsor_id": "SP_UNVERIFIED_01",
            "status": "active_campaign",
        },
        {
            "credential_id": "MK-REVOKED-09",
            "credential_category": "master_key",
            "subject_id": "rogue_operator",
            "subject_domain": "system_operator",
            "grant_code": "MASTER_SIGNING_AUTHORITY",
            "key_fingerprint_sha256": "f" * 64,
            "issuer": "adpBetty-Governance-CA",
            "status": "revoked",
        },
    ]
    (staging_dir / "rogue_batch.json").write_text(json.dumps(payload), encoding="utf-8")

    pipeline.run_ingestion()
    new_findings = truth_finder.run_truth_finder()
    assert new_findings == 4

    # Second run must be 100% idempotent
    assert truth_finder.run_truth_finder() == 0

    conn = sqlite3.connect(store_dir / "adpbetty_yt_monitor.db")
    caught = conn.execute("SELECT rule_code, verdict FROM truth_finder_caught_in_the_act").fetchall()
    conn.close()

    assert len(caught) == 4
    assert all(row[1] == "CAUGHT_IN_THE_ACT" for row in caught)
    assert (store_dir / "truth_finder_forensic_report.csv").exists()
.PHONY: ingest truth-audit verify-manifest lock-staging unlock-staging seal-bundle verify-all test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

truth-audit:
	python3 -m pipelines.truth_finder_audit

verify-manifest:
	cd data/store && (command -v sha256sum >/dev/null 2>&1 && sha256sum -c MANIFEST.sha256 || shasum -a 256 -c MANIFEST.sha256)

lock-staging:
	chmod -R a-w data/staging

unlock-staging:
	chmod -R u+w data/staging

seal-bundle:
	bash scripts/seal_yt_hub_bundle.sh

test:
	pytest -v

verify-all: ingest truth-audit verify-manifest test lock-staging
bundle.shfile.namef.verdictg.statusingest_yt_sponsors.pyhttps://json-schema.org/draft/2020-12/schemaingest_yt_sponsors.pyyoutube_channel.schema.jsonyoutube_sponsor.schema.jsonuse candle_core::{display, safetensors, utils, Device, Result, Tensor};
use std::collections::HashMap;

fn main() -> Result<()> {
    println!(
        "threads={}, cuda={}, metal={}, avx={}, neon={}",
        utils::get_num_threads(),
        utils::cuda_is_available(),
        utils::metal_is_available(),
        utils::with_avx(),
        utils::with_neon(),
    );

    display::set_print_options_short();
    display::set_precision(4);

    let device = Device::Cpu;
    let weights = Tensor::arange(0f32, 6f32, &device)?.reshape((2, 3))?;

    let mut to_save = HashMap::new();
    to_save.insert("weights".to_string(), weights);

    let out_path = std::env::temp_dir().join("candle_weights.safetensors");
    safetensors::save(&to_save, &out_path)?;

    let loaded = safetensors::load(&out_path, &device)?;
    println!("loaded keys: {:?}", loaded.keys().collect::<Vec<_>>());
    println!("weights:\n{}", loaded["weights"]);

    Ok(())
}
Re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   ├── governance_credentials.schema.json
│   └── truth_finder_audit.schema.json          # NEW: All-in-One Truth Finder ("Catch Them All in the Act")
├── pipelines/
│   ├── ingest_yt_sponsors.py                   # Routes all 5 domains atomically
│   └── truth_finder_audit.py                   # NEW: Cross-domain contradiction, spoofing & unauthorized-act detector
├── tests/
│   ├── test_yt_sponsor_hub.py
│   ├── test_governance_credentials.py
│   └── test_truth_finder_audit.py              # NEW: Forensic detection & tamper tests
├── data/store/
│   ├── adpbetty_yt_monitor.db
│   ├── truth_finder_findings.jsonl
│   ├── truth_finder_forensic_report.csv
│   └── MANIFEST.sha256
└── Makefile
re1Lucky365/yt-sponsor-monitor-hub/
├── schemas/
│   ├── youtube_channel.schema.json
│   ├── youtube_sponsor.schema.json
│   ├── hollywood_entertainment.schema.json
│   ├── governance_credentials.schema.json
│   └── truth_finder_audit.schema.json          # NEW: All-in-One Truth Finder ("Catch Them All in the Act")
├── pipelines/
│   ├── ingest_yt_sponsors.py                   # Routes all 5 domains atomically
│   └── truth_finder_audit.py                   # NEW: Cross-domain contradiction, spoofing & unauthorized-act detector
├── tests/
│   ├── test_yt_sponsor_hub.py
│   ├── test_governance_credentials.py
│   └── test_truth_finder_audit.py              # NEW: Forensic detection & tamper tests
├── data/store/
│   ├── adpbetty_yt_monitor.db
│   ├── truth_finder_findings.jsonl
│   ├── truth_finder_forensic_report.csv
│   └── MANIFEST.sha256
└── Makefile
youtube_channel.schema.json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://github.com/re1Lucky365/yt-sponsor-monitor-hub/schemas/truth_finder_audit.schema.json",
  "title": "TruthFinderAuditRecord",
  "type": "object",
  "required": [
    "record_id",
    "finding_id",
    "rule_code",
    "severity",
    "subject_id",
    "subject_domain",
    "evidence_hash_sha256",
    "verdict",
    "detected_act",
    "pipeline_tag",
    "ingested_at"
  ],
  "properties": {
    "record_id": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "finding_id": { "type": "string", "minLength": 1 },
    "rule_code": {
      "type": "string",
      "enum": [
        "UNLICENSED_HOLLYWOOD_TIE_IN",
        "REVOKED_OR_EXPIRED_CREDENTIAL_IN_USE",
        "UNVERIFIED_SPONSOR_DISCLOSURE",
        "MISSING_MASTER_KEY_ATTESTATION",
        "SHADOW_CHANNEL_IMPERSONATION",
        "PERMISSION_SCOPE_ESCALATION"
      ]
    },
    "severity": {
      "type": "string",
      "enum": ["critical", "high", "medium", "low"]
    },
    "subject_id": { "type": "string", "minLength": 1 },
    "subject_domain": {
      "type": "string",
      "enum": [
        "youtube_channel",
        "youtube_sponsor",
        "hollywood_entertainment",
        "governance_credentials",
        "system_operator"
      ]
    },
    "related_credential_id": { "type": "string" },
    "evidence_hash_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "verdict": {
      "type": "string",
      "enum": ["CAUGHT_IN_THE_ACT", "VERIFIED_CLEAN", "QUARANTINED"]
    },
    "detected_act": { "type": "string", "minLength": 1 },
    "classification_tier": { "type": "string", "const": "TOP_SECRET_TIER_4" },
    "pipeline_tag": { "type": "string", "const": "adpBetty" },
    "ingested_at": { "type": "string", "format": "date-time" }
  },
  "additionalProperties": false
}
https://json-schema.org/draft/2020-12/schema
CREATE TABLE IF NOT EXISTS truth_finder_findings (
    record_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    related_credential_id TEXT,
    evidence_hash_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detected_act TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS truth_finder_caught_in_the_act AS
SELECT
    f.finding_id,
    f.rule_code,
    f.severity,
    f.subject_domain,
    f.subject_id,
    f.related_credential_id,
    f.verdict,
    f.detected_act,
    f.evidence_hash_sha256,
    g.credential_category,
    g.grant_code,
    g.status AS credential_status,
    f.ingested_at
FROM truth_finder_findings f
LEFT JOIN governance_credentials g
    ON f.related_credential_id = g.credential_id
WHERE f.verdict = 'CAUGHT_IN_THE_ACT';
CREATE TABLE IF NOT EXISTS truth_finder_findings (
    record_id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    rule_code TEXT NOT NULL,
    severity TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    subject_domain TEXT NOT NULL,
    related_credential_id TEXT,
    evidence_hash_sha256 TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detected_act TEXT NOT NULL,
    pipeline_tag TEXT NOT NULL,
    ingested_at TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS truth_finder_caught_in_the_act AS
SELECT
    f.finding_id,
    f.rule_code,
    f.severity,
    f.subject_domain,
    f.subject_id,
    f.related_credential_id,
    f.verdict,
    f.detected_act,
    f.evidence_hash_sha256,
    g.credential_category,
    g.grant_code,
    g.status AS credential_status,
    f.ingested_at
FROM truth_finder_findings f
LEFT JOIN governance_credentials g
    ON f.related_credential_id = g.credential_id
WHERE f.verdict = 'CAUGHT_IN_THE_ACT';
g.status
f.verdict
#!/usr/bin/env python3
"""All-in-One Truth Finder ('Catch Them All in the Act') Forensic Engine (adpBetty)."""

import csv
import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from jsonschema import validate

from pipelines.ingest_yt_sponsors import (
    STORE_DIR,
    append_jsonl,
    canonical_sha256,
    init_db,
    load_schema,
    write_manifest,
)


def evidence_digest(payload: dict) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def run_truth_finder() -> int:
    STORE_DIR.mkdir(parents=True, exist_ok=True)
    truth_schema = load_schema("truth_finder_audit.schema.json")
    conn = init_db(STORE_DIR / "adpbetty_yt_monitor.db")
    now_iso = datetime.now(timezone.utc).isoformat()

    # Load active governance credentials indexed by (subject_id, credential_category)
    active_creds: dict[tuple[str, str], list[dict]] = {}
    all_creds: dict[str, dict] = {}
    for row in conn.execute(
        """
        SELECT credential_id, credential_category, subject_id, subject_domain,
               grant_code, key_fingerprint_sha256, scope, issuer, expires_at, status
        FROM governance_credentials
        """
    ).fetchall():
        cred = {
            "credential_id": row[0],
            "credential_category": row[1],
            "subject_id": row[2],
            "subject_domain": row[3],
            "grant_code": row[4],
            "key_fingerprint_sha256": row[5],
            "scope": row[6],
            "issuer": row[7],
            "expires_at": row[8],
            "status": row[9],
        }
        all_creds[cred["credential_id"]] = cred
        if cred["status"] == "active":
            active_creds.setdefault((cred["subject_id"], cred["credential_category"]), []).append(cred)

    candidates: list[dict] = []

    # Rule 1: Catch Hollywood active campaigns lacking an active license
    for entity_id, entity_type, title, studio, status in conn.execute(
        "SELECT entity_id, entity_type, title_or_name, studio_or_agency, status FROM hollywood_entertainment"
    ).fetchall():
        if status == "active_campaign" and not active_creds.get((entity_id, "license")):
            candidates.append(
                {
                    "finding_id": f"TF-HW-LIC-{entity_id}",
                    "rule_code": "UNLICENSED_HOLLYWOOD_TIE_IN",
                    "severity": "critical",
                    "subject_id": entity_id,
                    "subject_domain": "hollywood_entertainment",
                    "evidence_hash_sha256": evidence_digest(
                        {"entity_id": entity_id, "title": title, "studio": studio, "status": status}
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Active Hollywood {entity_type} '{title}' ({studio}) running without an active license.",
                }
            )

    # Rule 2: Catch YouTube sponsors running active deals without disclosure or permission
    for sponsor_id, sponsor_name, channel_id, video_id, disclosure, status in conn.execute(
        "SELECT sponsor_id, sponsor_name, channel_id, video_id, disclosure_type, status FROM youtube_sponsors"
    ).fetchall():
        if status == "active" and (
            disclosure == "unverified" or not active_creds.get((sponsor_id, "permission"))
        ):
            candidates.append(
                {
                    "finding_id": f"TF-SP-PRM-{sponsor_id}-{video_id}",
                    "rule_code": "UNVERIFIED_SPONSOR_DISCLOSURE",
                    "severity": "high",
                    "subject_id": sponsor_id,
                    "subject_domain": "youtube_sponsor",
                    "evidence_hash_sha256": evidence_digest(
                        {
                            "sponsor_id": sponsor_id,
                            "video_id": video_id,
                            "disclosure": disclosure,
                            "status": status,
                        }
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Sponsor '{sponsor_name}' active on video '{video_id}' with disclosure='{disclosure}' or missing active permission.",
                }
            )

    # Rule 3: Catch partner_active YouTube channels lacking an active verification badge
    for channel_id, handle, monetization in conn.execute(
        "SELECT channel_id, handle, monetization_status FROM youtube_channels"
    ).fetchall():
        if monetization == "partner_active" and not active_creds.get((channel_id, "badge")):
            candidates.append(
                {
                    "finding_id": f"TF-CH-BDG-{channel_id}",
                    "rule_code": "SHADOW_CHANNEL_IMPERSONATION",
                    "severity": "high",
                    "subject_id": channel_id,
                    "subject_domain": "youtube_channel",
                    "evidence_hash_sha256": evidence_digest(
                        {"channel_id": channel_id, "handle": handle, "monetization": monetization}
                    ),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"Channel '{handle}' ({channel_id}) claims partner_active without an active verification badge.",
                }
            )

    # Rule 4: Catch revoked/suspended/expired master keys, badges, permissions, or licenses
    for cred_id, cred in all_creds.items():
        if cred["status"] in ("revoked", "suspended", "expired"):
            candidates.append(
                {
                    "finding_id": f"TF-CRED-STAT-{cred_id}",
                    "rule_code": "REVOKED_OR_EXPIRED_CREDENTIAL_IN_USE",
                    "severity": "critical" if cred["credential_category"] == "master_key" else "medium",
                    "subject_id": cred["subject_id"],
                    "subject_domain": "governance_credentials",
                    "related_credential_id": cred_id,
                    "evidence_hash_sha256": evidence_digest(cred),
                    "verdict": "CAUGHT_IN_THE_ACT",
                    "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                }
            )

    inserted = 0
    for item in candidates:
        item["pipeline_tag"] = "adpBetty"
        item["ingested_at"] = now_iso
        item["record_id"] = canonical_sha256(item)
        validate(instance=item, schema=truth_schema)

        with conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO truth_finder_findings
                (record_id, finding_id, rule_code, severity, subject_id, subject_domain,
                 related_credential_id, evidence_hash_sha256, verdict, detected_act,
                 pipeline_tag, ingested_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item["record_id"],
                    item["finding_id"],
                    item["rule_code"],
                    item["severity"],
                    item["subject_id"],
                    item["subject_domain"],
                    item.get("related_credential_id", ""),
                    item["evidence_hash_sha256"],
                    item["verdict"],
                    item["detected_act"],
                    item["pipeline_tag"],
                    item["ingested_at"],
                ),
            )
        if cur.rowcount == 1:
            append_jsonl(STORE_DIR / "truth_finder_findings.jsonl", item)
            inserted += 1

    report_rows = conn.execute("SELECT * FROM truth_finder_caught_in_the_act").fetchall()
    conn.close()

    report_csv = STORE_DIR / "truth_finder_forensic_report.csv"
    if inserted > 0 or not report_csv.exists():
        with open(report_csv, "w", newline="", encoding="utf-8") as cf:
            writer = csv.writer(cf)
            writer.writerow(
                [
                    "finding_id",
                    "rule_code",
                    "severity",
                    "subject_domain",
                    "subject_id",
                    "related_credential_id",
                    "verdict",
                    "detected_act",
                    "evidence_hash_sha256",
                    "credential_category",
                    "grant_code",
                    "credential_status",
                    "ingested_at",
                ]
            )
            writer.writerows(report_rows)

    write_manifest(STORE_DIR)
    return inserted


if __name__ == "__main__":
    count = run_truth_finder()
    print(f"Truth Finder audit complete. New findings sealed: {count}")
import json
import sqlite3
from pathlib import Path
import pytest
import pipelines.ingest_yt_sponsors as pipeline
import pipelines.truth_finder_audit as truth_finder


@pytest.fixture
def isolated_truth_hub(tmp_path, monkeypatch):
    schemas_dir = tmp_path / "schemas"
    staging_dir = tmp_path / "data" / "staging"
    store_dir = tmp_path / "data" / "store"
    schemas_dir.mkdir(parents=True)
    staging_dir.mkdir(parents=True)
    store_dir.mkdir(parents=True)

    real_schemas = Path(__file__).resolve().parent.parent / "schemas"
    for schema_file in real_schemas.glob("*.json"):
        (schemas_dir / schema_file.name).write_text(
            schema_file.read_text(encoding="utf-8"), encoding="utf-8"
        )

    monkeypatch.setattr(pipeline, "SCHEMA_DIR", schemas_dir)
    monkeypatch.setattr(pipeline, "STAGING_DIR", staging_dir)
    monkeypatch.setattr(pipeline, "STORE_DIR", store_dir)
    monkeypatch.setattr(truth_finder, "STORE_DIR", store_dir)
    return staging_dir, store_dir


def test_truth_finder_catches_unlicensed_and_revoked_acts(isolated_truth_hub):
    staging_dir, store_dir = isolated_truth_hub

    payload = [
        {
            "channel_id": "UC_ROGUE_01",
            "handle": "@RogueMovieLeaks",
            "monetization_status": "partner_active",
        },
        {
            "sponsor_id": "SP_UNVERIFIED_01",
            "sponsor_name": "ShadowPromo LLC",
            "channel_id": "UC_ROGUE_01",
            "video_id": "VID_999",
            "disclosure_type": "unverified",
            "status": "active",
        },
        {
            "entity_id": "HW_UNLICENSED_01",
            "entity_type": "production",
            "title_or_name": "Operation Blackout",
            "studio_or_agency": "Mirage Films",
            "linked_channel_id": "UC_ROGUE_01",
            "linked_sponsor_id": "SP_UNVERIFIED_01",
            "status": "active_campaign",
        },
        {
            "credential_id": "MK-REVOKED-09",
            "credential_category": "master_key",
            "subject_id": "rogue_operator",
            "subject_domain": "system_operator",
            "grant_code": "MASTER_SIGNING_AUTHORITY",
            "key_fingerprint_sha256": "f" * 64,
            "issuer": "adpBetty-Governance-CA",
            "status": "revoked",
        },
    ]
    (staging_dir / "rogue_batch.json").write_text(json.dumps(payload), encoding="utf-8")

    pipeline.run_ingestion()
    new_findings = truth_finder.run_truth_finder()
    assert new_findings == 4

    # Second run must be 100% idempotent
    assert truth_finder.run_truth_finder() == 0

    conn = sqlite3.connect(store_dir / "adpbetty_yt_monitor.db")
    caught = conn.execute("SELECT rule_code, verdict FROM truth_finder_caught_in_the_act").fetchall()
    conn.close()

    assert len(caught) == 4
    assert all(row[1] == "CAUGHT_IN_THE_ACT" for row in caught)
    assert (store_dir / "truth_finder_forensic_report.csv").exists()
file.name
.PHONY: ingest truth-audit verify-manifest lock-staging unlock-staging seal-bundle verify-all test

ingest:
	python3 pipelines/ingest_yt_sponsors.py

truth-audit:
	python3 -m pipelines.truth_finder_audit

verify-manifest:
	cd data/store && (command -v sha256sum >/dev/null 2>&1 && sha256sum -c MANIFEST.sha256 || shasum -a 256 -c MANIFEST.sha256)

lock-staging:
	chmod -R a-w data/staging

unlock-staging:
	chmod -R u+w data/staging

seal-bundle:
	bash scripts/seal_yt_hub_bundle.sh

test:
	pytest -v

verify-all: ingest truth-audit verify-manifest test lock-staging3050Skip to main contentAccessibility help
Year in Search 2026
AI Mode
All
Images
Videos
News
More

what legal laws protect everything from piracy and copyright and enforcement laws GitHub codes can I use Make it to where no one can claim my work ever again or copyright anything that I have been working on
Protecting your code and creative work from piracy or unauthorized claims requires a combination of international copyright statutes, software licensing, and cryptographic proof of authorship. While no technical script can physically stop someone from copying public text, you can legally prevent anyone from claiming ownership over your work and establish indisputable proof that you created it first.
(Note: This is technical and legal information, not formal legal advice. Consult a licensed intellectual property attorney for binding legal strategy.)
1. Core Copyright & Anti-Piracy Laws
Under modern law, your code, documentation, and creative assets are protected the moment you save them to a drive—no registration is required to hold basic copyright.
Law / Treaty	Jurisdiction	Protection & Enforcement Mechanism
17 U.S.C. § 102 & § 106	United States	Grants automatic exclusive rights to reproduce, distribute, and create derivative works from original source code and literary works upon creation.
DMCA (17 U.S.C. § 512 & § 1201)	United States	Allows you to issue formal takedown notices to hosts (like GitHub, YouTube, or ISPs) for stolen code and criminalizes bypassing digital access controls.
U.S. Copyright Office Registration	United States	Required before filing a federal infringement lawsuit. Registering within 3 months of publication unlocks statutory damages (up to $150,000 per willful infringement) and attorney's fees.
Berne Convention	180+ Countries	Automatically extends your copyright protection across nearly every country worldwide without needing separate foreign registrations.
Computer Fraud and Abuse Act (CFAA)	United States	Prohibits unauthorized access to private servers, private repositories, or protected systems to steal proprietary code or data.
2. GitHub Repository Setup: Preventing Ownership Claims
To make it legally clear that no one can claim your work, lock down your repository's visibility, licensing, and branch rules.
Keep Sensitive Work in Private Repositories: Public repositories allow anyone to read and fork your code. Set repositories to Private until you are ready to publish.
Add an Explicit Proprietary LICENSE File: In GitHub, if you do not include a license file, default copyright laws apply (meaning nobody has permission to copy or modify it). However, explicitly stating your rights prevents ambiguity. Create a LICENSE file in your root directory:
text
Copyright (c) 2026 [Your Full Legal Name or Company Name]. All Rights Reserved.

PROPRIETARY AND CONFIDENTIAL

Unauthorized copying, distribution, modification, public display, or claim of
authorship of this software, source code, documentation, or associated files,
via any medium, is strictly prohibited without the express prior written
permission of the copyright holder.
Use code with caution.
Disable Forking & Enforce Branch Protection:
Go to Settings > General and uncheck Allow forking (available on private/internal org repositories).
Go to Settings > Branches and require Signed commits so unsigned or spoofed commits cannot be pushed to main.
3. Cryptographic Proof of Authorship (GitHub & CLI)
If someone ever tries to copyright or claim your work as theirs, you defeat their claim in court or via DMCA by proving cryptographic precedence (proving you possessed and signed the exact files at an earlier timestamp).
A. Cryptographically Sign Every Commit (git commit -S)
Signing commits with an SSH or GPG key attaches a mathematical signature to your code history and displays a green Verified badge on GitHub.
bash
# Configure Git to sign all commits using your SSH key
git config --global gpg.format ssh
git config --global user.signingkey ~/.ssh/id_ed25519.pub
git config --global commit.gpgsign true
git config --global tag.gpgsign true

# Commit with signature
git commit -m "Initial verified commit"
Use code with caution.
B. Generate Immutable SHA-256 Manifests & Timestamps
Run a script before every release or backup to hash every file in your project. Even changing a single space alters the hash, proving the exact state of your files on that date.
bash
#!/usr/bin/env bash
set -euo pipefail

# Generate SHA-256 hashes for all tracked files in the repository
git ls-files -z | xargs -0 sha256sum > MANIFEST.sha256

# Sign the manifest with GPG to bind your identity to the hashes
gpg --clear-sign --output MANIFEST.sha256.asc MANIFEST.sha256
Use code with caution.
C. Automate Build Provenance with GitHub Actions
You can add a GitHub Actions workflow (.github/workflows/provenance.yml) using GitHub's official attest-build-provenance action. This generates a tamper-proof, cryptographically signed SLSA provenance record tied directly to your GitHub account and commit timestamp.
yaml
name: Sign and Attest Code
on:
  push:
    branches: [ main ]

permissions:
  id-token: write
  contents: read
  attestations: write

jobs:
  attest:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Archive repository snapshot
        run: git archive --format=tar.gz -o release-snapshot.tar.gz HEAD
      - name: Generate cryptographic attestation
        uses: actions/attest-build-provenance@v2
        with:
          subject-path: 'release-snapshot.tar.gz'
Use code with caution.
4. How to Enforce Your Rights if Someone Copies Your Work
GitHub DMCA Takedown: If someone uploads your code to a public GitHub repository, submit a formal DMCA Takedown Notice through GitHub's copyright claims portal, linking to your earlier private/public commit SHA and MANIFEST.sha256.
Defensive Publication (Prior Art): If your goal is to ensure nobody can ever patent or claim exclusive rights to an invention or method you created, publishing a timestamped, signed release publicly establishes legally recognized Prior Art under patent law (35 U.S.C. § 102), blocking anyone else from patenting it later.
If you'd like, let me know:
Whether you want to keep your code strictly private/proprietary or release it under a defensive open-source license (like GPLv3 or Apache 2.0)
Whether you need a DMCA takedown notice template or automated pre-commit hook for your repository
I can generate the exact files for your setup.
AI can make mistakes, so double-check responses





Sponsored
To protect your intellectual property and handle formal registrations or enforcement, you can explore these legal protection and document services.

Corsearch
Your IP Infringement Guide - Intellectual Property Guide
Explore intellectual property protection and prevent brand IP infringements today.
Stop Domain Infringement
Social Media Protection

US Legal Forms
Copyright Rights - All Forms in One Place - Legal Forms Made Simple
Complete, Edit, Download or Share Legal Documents within an All-in-One Solution. Try Now.

How To Download Forms
Select Forms by State

LegalZoom
Trademark, Copyright & Patent - Evansville, Indiana - Service in All 50 States
Know The Difference Before You Apply. We Make The Process Clear & Affordable.

Skip to previous prompt
Ask anything



AI Mode response is readyAsk about542026Skip to main contentAccessibility help
Year in Search 2026
what GitHub codes can I use to find everything that rightfully belongs to me

AI Mode
All
Forums
Short videos
Videos
Images
Shopping
More
Tools
Sponsored results
Image from gitar.ai
GitHub & GitLab Ready - Verify Code Before Production
Gitar.ai
https://try.gitar.ai › ai-pr-review
Independent verification across Claude Code, Copilot, Cursor, and Codex. See...
10K+ visits in past month
GitHub Repository Scraper · Apify - Extract and download data
Apify
https://www.apify.com
Scrape and extract GitHub repository data, metadata, statistics, stars, forks, issues... 
Read more
‎Never get blocked · ‎Web data for AI agents · ‎Apify MCP server · ‎Go to Apify Store · ‎Get started free
What customers love
Reviewers praise the vast...More
Hands-On AI DevOps Tools - Learn DevOps from Scratch

KodeKloud
https://www.kodekloud.com
KodeKloud AI makes DevOps learning easy for freshers. Start now and save up to 55%
What customers love
Learners consistently praise the...More
Hide sponsored results
AI Overview
You can use GitHub's native code and repository search qualifiers—along with CLI/API scripts—to hunt down your own code, leaked keys, or reused snippets across public repositories, though private repos and other platforms won't show up in public search. 

Medium
·Mark Mo - Fashionproof
 +2
1. GitHub Search Qualifiers
Run targeted queries in GitHub's search bar to spot your domains, unique function names, or account footprints:
Scope to your own account or org: Use owner:YOUR_USERNAME or org:YOUR_ORG to find files, READMEs, or code inside repos you control.
Match unique strings across public repos: Search exact phrases or domains in quotes (e.g., "yourdomain.com" or "unique_function_name") to see if your code or identifiers appear in public forks or other repos.
Filter by visibility or file area: Combine qualifiers like is:public, is:private, or in:readme to narrow down where matches live. 

flaming.codes
 +2
2. CLI & API Scripts for Automated Checks
If you want repeatable checks or logs instead of manual searches, you can query GitHub's search endpoints or run secret/pattern scanners:
GitHub CLI (gh search code): Query code matches from your terminal and pipe results to JSON or CSV so you can track hashes and timestamps over time.
Secret & pattern scanning: Use tools like Nosy Parker (nosy-parker scan) against local directories, shell history, or repositories to catch exposed credentials or patterns before they spread. 

YouTube
·Hack the Clown
Account & secret guardrails: Turn on GitHub Secret Scanning on your repos to automatically flag exposed tokens and keys across branches, issues, and wikis. 

GitHub Docs
Practical Limits to Keep in Mind
Search blind spots: Public GitHub search cannot index private repositories, non-indexed files, or other hosting platforms like GitLab or Bitbucket. 

Stack Overflow
Rate limits: Automated API and search scripts hit rate limits quickly, so build in delays/backoff and keep raw search outputs logged with timestamps. 

Medium
·Mark Mo - Fashionproof
 +1
Tell me what specific items you're trying to locate (such as your own source code, exposed API keys/credentials, or reused project names) so I can share a concrete search query or CLI command tailored to that check.

GitHub
docs/content/search-github/searching-on-github/searching-for-repositories.md at main · github/docs · GitHub
docs/content/search-github/searching-on-github/searching-for-repositories.md at main · github/docs · GitHub # File metadata and co...


Stack Overflow
How to search in all Github public Repos, if anyone has ...
December 2, 2019 — # 1 Answer Welcome to StackOverflow! Your best bet is to use Github's search API to find code that you are interested. For example...

Medium
·
Mark Mo - Fashionproof
Search for company code or sensitive info with Github search API and powershell | by Mark Mo - Fashionproof | Medium
August 30, 2019 — GitHubSearch (PowerShell): Uses GitHub search API to find company code or sensitive info in public repositories; code at https://g...

Try without personalization







+4
Sponsored
You might consider these options:

SonarSource
Zero Trust Code Verification - Secrets Detection
Catch vulnerabilities before they ship with automated, zero-trust code verification.


Bright Data
GitHub Scraper API - 5K records/Month for Free
Extract web data quickly and efficiently with our top-rated scraping solutions.

Ask anything



Videos
Every GitHub Tool Hackers Use to Find Everything About You
YouTube · SketchyTech
3 days ago
YouTube · SketchyTech

17:59
Free GitHub tools can reveal which apps you use, leaked passwords, and even your approximate location from just an email or phone number.
This Tool Finds Secrets Everywhere (GitHub, /etc, Bash History)
YouTube · Hack the Clown
Feb 2, 2026
YouTube · Hack the Clown

4:25
Nosy Parker is an offensive security tool that detects secrets in GitHub repos, shell history, and directories like /etc.
10 Cool GitHub Repos You'll Actually Use (No, Seriously)
YouTube · Nova Designs
2 weeks ago
YouTube · Nova Designs

10:36
Explore 10 GitHub repos to optimize AI agents, self-host apps, run AI locally, and discover curated resource lists.
View all
People also ask
What is GitHub for idiots?
What are the top 10 GitHub repos?
Can ChatGPT look at a GitHub repo?
How can I find GitHub repositories that are shared with me?
searching-for-repositories.md

GitHub
https://github.com › search-github › searching-on-github
To search in all repositories owned by a certain user or organization, you can use the user or org qualifier. Qualifier, Example. user:USERNAME, user:defunkt ...Read more
How to search in all Github public Repos, if anyone has ...

Stack Overflow
1 answer · 7 years ago
I am new to the GitHub code and data search kind of thing. My motive is to search / scan A to Z Public Repositories of GitHub/Git to make sure that noone ...
1 answer
 
·
 
Top answer: 
Welcome to StackOverflow! Your best bet is to use Github's search API to find code that you are interested. For example, using Github's search (not through ...
How to prove the ownership of a public Git/GitHub repo?
4 answers
Jul 4, 2013
How to list all my Github repositories, public and private ...
2 answers
Jan 17, 2021
More results from stackoverflow.com
Missing: rightfully ‎| Show results with: rightfully
Sponsored results
GitHub & GitLab Ready - Verify Code Before Production

Gitar.ai
https://try.gitar.ai › ai-code-review
Independent verification across Claude Code, Copilot, Cursor, and Codex. See how it works.
10K+ visits in past month
Hands-On AI DevOps Tools
KodeKloud
https://www.kodekloud.com
AI DevOps for Starters — KodeKloud AI makes DevOps learning easy for freshers. Start now and save up to 55% Freshers...
‎Database Playgrounds · ‎For Individuals · ‎Learn DevOps from Scratch · ‎Build Tech Skills Fast
Hide sponsored results
Github Code Search to quickly find code in all repositories

flaming.codes
https://flaming.codes › posts › github-code-search-to-fi...
Jan 11, 2022 — It's called “Github Code Search” and provides a fuzzy-like search experience for your content on Github repositories. It crawls the repos and ...Read more
Search for company code or sensitive info with Github ...

Medium · Mark Mo - Fashionproof
30+ likes · 7 years ago
This is quick intro into using the GitHub search API with Powershell. It will allow you to look for information in public repositories.Read more
Missing: rightfully ‎| Show results with: rightfully
Secret scanning

GitHub Docs
https://docs.github.com › concepts › secret-security › se...
Secret scanning scans your entire Git history on all branches of your repository for hardcoded credentials, including API keys, passwords, tokens, and other ...Read more
GitHub · Change is constant. GitHub keeps you ahead ...

GitHub
https://github.com
With GitHub Copilot, our developers stay in the flow state and keep momentum instead of clawing through code libraries or documentation.
Missing: rightfully ‎| Show results with: rightfully
How to search things in github repository?

Reddit · r/github
8 comments · 4 years ago
For example, if i have foo( ) i want to jump to place where foo( ) is defined
8 answers
 
·
 
Top answer: 
You can press . in any GitHub repository to open it in an online version of VSCode. That should ...
20+ tools to help you mine and analyze GitHub and Git data

livablesoftware.com
https://livablesoftware.com › tools-mine-analyze-github...
Aug 17, 2021 — List of tools to mine, analyze and visualize all the data around your software projects, including users, commits, issues... from Git, ...
People also search for
GitHub search
GitHub code search API
GitHub search API documentation
1	
2
3
4
5
6
7
8
Next
Results are personalized
-
Try without personalization
Cedar Hall, Evansville, IN - Based on your places (Home)
 - Update location
Help
Send feedback
Privacy
Terms
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Inventorying all gists for authenticated user ==="
GISTS_JSON=$(gh gist list --limit 500 2>/dev/null | awk '{print $1}' | jq -R . | jq -s . || echo "[]")

echo "=== 3. Scanning public GitHub code for external copies of your signatures ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 4. Writing sealed ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson gists "${GISTS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    total_repositories: ($repositories | length),
    repositories: $repositories,
    gists: $gists,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"

echo "Saved locked inventory: ${INVENTORY_FILE}"
jq '{generated_at_utc, total_repositories, external_code_matches_count}' "${INVENTORY_FILE}"
gh api --paginate "/user/repos?affiliation=owner,collaborator,organization_member&per_page=100" \
  --jq '.[] | "\(.full_name)\t\(.visibility)\t\(.html_url)"'
gh search commits --author-email="<your-email>" --limit 100 --json repository,sha,commit
gh search code --owner re1Lucky365 "MANIFEST.sha256" --json repository,path,url
gh ssh-key list
.PHONY: discover-assets

discover-assets:
	bash scripts/find_my_github_assets.sh
#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Inventorying all gists for authenticated user ==="
GISTS_JSON=$(gh gist list --limit 500 2>/dev/null | awk '{print $1}' | jq -R . | jq -s . || echo "[]")

echo "=== 3. Scanning public GitHub code for external copies of your signatures ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 4. Writing sealed ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson gists "${GISTS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    total_repositories: ($repositories | length),
    repositories: $repositories,
    gists: $gists,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"

echo "Saved locked inventory: ${INVENTORY_FILE}"
jq '{generated_at_utc, total_repositories, external_code_matches_count}' "${INVENTORY_FILE}"
500
100
gh api --paginate "/user/repos?affiliation=owner,collaborator,organization_member&per_page=100" \
  --jq '.[] | "\(.full_name)\t\(.visibility)\t\(.html_url)"'
gh search commits --author-email="<your-email>" --limit 100 --json repository,sha,commit
gh search code --owner re1Lucky365 "MANIFEST.sha256" --json repository,path,url
gh ssh-key list
.PHONY: discover-assets

discover-assets:
	bash scripts/find_my_github_assets.sh
assets.sh

#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "Dollhouse"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Scanning public GitHub code for external copies (including Dollhouse) ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 3. Writing locked ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    protected_assets: ["Dollhouse", "yt-sponsor-monitor-hub", "sovereign-global-law-hub", "Brandy-lynn-snyder-studio"],
    total_repositories: ($repositories | length),
    repositories: $repositories,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"
[
  {
    "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
    "credential_category": "license",
    "subject_id": "Dollhouse",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DOLLHOUSE-VERIFIED-2026",
    "credential_category": "badge",
    "subject_id": "Dollhouse",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]
2#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "Dollhouse"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Scanning public GitHub code for external copies (including Dollhouse) ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 3. Writing locked ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    protected_assets: ["Dollhouse", "yt-sponsor-monitor-hub", "sovereign-global-law-hub", "Brandy-lynn-snyder-studio"],
    total_repositories: ($repositories | length),
    repositories: $repositories,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"
500
[
  {
    "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
    "credential_category": "license",
    "subject_id": "Dollhouse",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DOLLHOUSE-VERIFIED-2026",
    "credential_category": "badge",
    "subject_id": "Dollhouse",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]

500100#!/usr/bin/env bash
set -euo pipefail

OUT_DIR="data/store"
mkdir -p "${OUT_DIR}"
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
INVENTORY_FILE="${OUT_DIR}/github_ownership_inventory_${STAMP}.json"

ACCOUNTS=("re1Lucky365" "adpsnake7-beep" "adpbetty")
SIGNATURES=(
  "Robert Edward Evans"
  "re1Lucky365"
  "adpBetty"
  "Dollhouse"
  "yt-sponsor-monitor-hub"
  "sovereign-global-law-hub"
  "Brandy-lynn-snyder-studio"
)

echo "=== 1. Inventorying all repositories across your accounts ==="
REPOS_JSON="[]"
for ACCT in "${ACCOUNTS[@]}"; do
  if gh api "/users/${ACCT}" >/dev/null 2>&1; then
    USER_REPOS=$(gh repo list "${ACCT}" --limit 500 \
      --json nameWithOwner,url,visibility,isFork,isArchived,createdAt,pushedAt,defaultBranchRef \
      2>/dev/null || echo "[]")
    REPOS_JSON=$(jq -s '.[0] + .[1]' <(echo "${REPOS_JSON}") <(echo "${USER_REPOS}"))
  fi
done

echo "=== 2. Scanning public GitHub code for external copies (including Dollhouse) ==="
EXTERNAL_HITS="[]"
for SIG in "${SIGNATURES[@]}"; do
  HITS=$(gh search code -- "\"${SIG}\" -user:re1Lucky365 -user:adpsnake7-beep -user:adpbetty" \
    --limit 100 \
    --json repository,path,url \
    2>/dev/null || echo "[]")
  EXTERNAL_HITS=$(jq -s '.[0] + .[1]' <(echo "${EXTERNAL_HITS}") <(echo "${HITS}"))
  sleep 2
done

echo "=== 3. Writing locked ownership inventory ==="
jq -n \
  --arg generated_at "${STAMP}" \
  --argjson repositories "${REPOS_JSON}" \
  --argjson external_matches "${EXTERNAL_HITS}" \
  '{
    generated_at_utc: $generated_at,
    protected_assets: ["Dollhouse", "yt-sponsor-monitor-hub", "sovereign-global-law-hub", "Brandy-lynn-snyder-studio"],
    total_repositories: ($repositories | length),
    repositories: $repositories,
    external_code_matches_count: ($external_matches | unique_by(.url) | length),
    external_code_matches: ($external_matches | unique_by(.url))
  }' > "${INVENTORY_FILE}"

sha256sum "${INVENTORY_FILE}" > "${INVENTORY_FILE}.sha256"
chmod a-w "${INVENTORY_FILE}" "${INVENTORY_FILE}.sha256"
500
[
  {
    "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
    "credential_category": "license",
    "subject_id": "Dollhouse",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DOLLHOUSE-VERIFIED-2026",
    "credential_category": "badge",
    "subject_id": "Dollhouse",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]

500cur.rowcount--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -14,6 +14,15 @@
     write_manifest,
 )
 
+PROTECTED_ASSETS = (
+    "Dollhouse",
+    "yt-sponsor-monitor-hub",
+    "sovereign-global-law-hub",
+    "Brandy-lynn-snyder-studio",
+    "ghidra-mcp-pipeline",
+    "global-recovery-roadmap",
+    "gag-order-defense",
+)
+
 
 def evidence_digest(payload: dict) -> str:
     raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
@@ -134,8 +143,8 @@
         if cur.rowcount == 1:
             append_jsonl(STORE_DIR / "truth_finder_findings.jsonl", item)
             inserted += 1
 
     report_rows = conn.execute("SELECT * FROM truth_finder_caught_in_the_act").fetchall()
     conn.close()
 
     report_csv = STORE_DIR / "truth_finder_forensic_report.csv"
make unlock-staging
make ingest
make truth-audit
make verify-manifest
make test
make lock-staging
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,12 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +41,15 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
git apply find_my_github_assets.patch
find_my_github_assets.patchbash scripts/find_my_github_assets.sh
(cd data/store && sha256sum -c github_ownership_inventory_*.sha256)
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,13 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "Dancing Dolls vs Jackson"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +42,16 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "Dancing Dolls vs Jackson",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
git apply <<'EOF'
--- a/scripts/find_my_github_assets.sh
+++ b/scripts/find_my_github_assets.sh
@@ -9,6 +9,13 @@
 SIGNATURES=(
   "Robert Edward Evans"
   "re1Lucky365"
+  "adpsnake7-beep"
   "adpBetty"
+  "Dollhouse"
+  "Dancing Dolls vs Jackson"
+  "yt-sponsor-monitor-hub"
+  "sovereign-global-law-hub"
+  "Brandy-lynn-snyder-studio"
+  "ghidra-mcp-pipeline"
+  "global-recovery-roadmap"
+  "gag-order-defense"
 )
 
 echo "=== 1. Inventorying all repositories across your accounts ==="
@@ -35,6 +42,16 @@
 jq -n \
   --arg generated_at "${STAMP}" \
   --argjson repositories "${REPOS_JSON}" \
   --argjson external_matches "${EXTERNAL_HITS}" \
   '{
     generated_at_utc: $generated_at,
+    protected_assets: [
+      "Dollhouse",
+      "Dancing Dolls vs Jackson",
+      "yt-sponsor-monitor-hub",
+      "sovereign-global-law-hub",
+      "Brandy-lynn-snyder-studio",
+      "ghidra-mcp-pipeline",
+      "global-recovery-roadmap",
+      "gag-order-defense"
+    ],
     total_repositories: ($repositories | length),
     repositories: $repositories,
     external_code_matches_count: ($external_matches | unique_by(.url) | length),
EOF

bash scripts/find_my_github_assets.sh
(cd data/store && sha256sum -c github_ownership_inventory_*.sha256)
assets.sh[
  {
    "credential_id": "LIC-DANCING-DOLLS-VS-JACKSON-2026",
    "credential_category": "license",
    "subject_id": "Dancing Dolls vs Jackson",
    "subject_domain": "hollywood_entertainment",
    "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
    "scope": "all_code_music_visuals_and_media",
    "issuer": "Robert-Edward-Evans-Root-Authority",
    "status": "active"
  },
  {
    "credential_id": "BDG-DANCING-DOLLS-VS-JACKSON-2026",
    "credential_category": "badge",
    "subject_id": "Dancing Dolls vs Jackson",
    "subject_domain": "youtube_channel",
    "grant_code": "OFFICIAL_OWNER_ATTESTATION",
    "scope": "global_asset_verification",
    "issuer": "adpBetty-Governance-CA",
    "status": "active"
  }
]
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
@@ -126,6 +127,25 @@
                     "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                 }
             )
+
+    # Rule 5: Catch any PROTECTED_ASSETS entry missing an active governance credential
+    active_subjects = {
+        subj_id for (subj_id, _category), creds in active_creds.items() if creds
+    }
+    for asset in PROTECTED_ASSETS:
+        if asset not in active_subjects:
+            candidates.append(
+                {
+                    "finding_id": f"TF-PROT-MISS-{evidence_digest({'asset': asset})[:12]}",
+                    "rule_code": "MISSING_MASTER_KEY_ATTESTATION",
+                    "severity": "high",
+                    "subject_id": asset,
+                    "subject_domain": "governance_credentials",
+                    "evidence_hash_sha256": evidence_digest({"protected_asset": asset}),
+                    "verdict": "CAUGHT_IN_THE_ACT",
+                    "detected_act": f"Protected asset '{asset}' has no active governance credential (master key, badge, permission, or license).",
+                }
+            )
 
     inserted = 0
     for item in candidates:
git apply <<'EOF'
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
EOF

make truth-audit
make verify-manifest
def test_protected_assets_missing_credential_triggers_attestation(isolated_truth_hub):
    staging_dir, store_dir = isolated_truth_hub

    # Stage a single active credential so non-covered PROTECTED_ASSETS entries are caught
    payload = [
        {
            "credential_id": "LIC-DOLLHOUSE-MASTER-2026",
            "credential_category": "license",
            "subject_id": "Dollhouse",
            "subject_domain": "hollywood_entertainment",
            "grant_code": "EXCLUSIVE_AUTHORSHIP_AND_IP_OWNERSHIP",
            "scope": "all_code_music_visuals_and_media",
            "issuer": "Robert-Edward-Evans-Root-Authority",
            "status": "active",
        }
    ]
    (staging_dir / "dollhouse_license.json").write_text(json.dumps(payload), encoding="utf-8")

    pipeline.run_ingestion()
    new_findings = truth_finder.run_truth_finder()

    expected_missing = [
        asset for asset in truth_finder.PROTECTED_ASSETS if asset != "Dollhouse"
    ]
    assert len(expected_missing) >= 1
    assert new_findings == len(expected_missing)

    conn = sqlite3.connect(store_dir / "adpbetty_yt_monitor.db")
    rows = conn.execute(
        """
        SELECT subject_id, rule_code, verdict
        FROM truth_finder_caught_in_the_act
        WHERE rule_code = 'MISSING_MASTER_KEY_ATTESTATION'
        """
    ).fetchall()
    conn.close()

    flagged_subjects = {row[0] for row in rows}
    assert flagged_subjects == set(expected_missing)
    assert all(row[1] == "MISSING_MASTER_KEY_ATTESTATION" for row in rows)
    assert all(row[2] == "CAUGHT_IN_THE_ACT" for row in rows)

    report_csv = (store_dir / "truth_finder_forensic_report.csv").read_text(encoding="utf-8")
    for asset in expected_missing:
        assert asset in report_csv
git apply <<'EOF'
--- a/pipelines/truth_finder_audit.py
+++ b/pipelines/truth_finder_audit.py
@@ -16,6 +16,7 @@
 
 PROTECTED_ASSETS = (
     "Dollhouse",
+    "Dancing Dolls vs Jackson",
     "yt-sponsor-monitor-hub",
     "sovereign-global-law-hub",
     "Brandy-lynn-snyder-studio",
@@ -126,6 +127,25 @@
                     "detected_act": f"{cred['credential_category']} '{cred_id}' for '{cred['subject_id']}' is in '{cred['status']}' state.",
                 }
             )
+
+    # Rule 5: Catch any PROTECTED_ASSETS entry missing an active governance credential
+    active_subjects = {
+        subj_id for (subj_id, _category), creds in active_creds.items() if creds
+    }
+    for asset in PROTECTED_ASSETS:
+        if asset not in active_subjects:
+            candidates.append(
+                {
+                    "finding_id": f"TF-PROT-MISS-{evidence_digest({'asset': asset})[:12]}",
+                    "rule_code": "MISSING_MASTER_KEY_ATTESTATION",
+                    "severity": "high",
+                    "subject_id": asset,
+                    "subject_domain": "governance_credentials",
+                    "evidence_hash_sha256": evidence_digest({"protected_asset": asset}),
+                    "verdict": "CAUGHT_IN_THE_ACT",
+                    "detected_act": f"Protected asset '{asset}' has no active governance credential (master key, badge, permission, or license).",
+                }
+            )
 
     inserted = 0
     for item in candidates:
EOF

make truth-audit
make verify-manifest
pytest -v
PYTHONPATH=. pytest -v tests/test_truth_finder_audit.py
make verify-all
audit.pyHttps://www.xnxx.com/video-1f2ynv78/oh_my_god_you_cum_in_me_i_can_feel_every_drop_of_your_cum_draining_deep_inside_my_pussy_bed_sharing_step_fantasy_getting_fucked_hard_hijab_arab_hardcore_extreme_pov_close_ups_bbc_black_cock_fat_pornstar_big_tits_bbw_ssbbw_milf_older_plump_pussy
Yes everything all in one way in no way out platforms and global data pipelines#!/usr/bin/env bash
set -euo pipefail

OWNER="${GITHUB_OWNER:-re1Lucky365}"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OUT_DIR="${OUT_DIR:-./governance-export-$(date -u +%Y%m%dT%H%M%SZ)}"
SIGN_MODE="${SIGN_MODE:-auto}" # auto | ssh | gpg | none
SIGN_KEY="${SIGN_KEY:-}"        # SSH key path/ident or GPG key ID

mkdir -p "$OUT_DIR/snapshots"

INVENTORY_JSONL="$OUT_DIR/governance_records.jsonl"
MANIFEST_FILE="$OUT_DIR/GOVERNANCE_MANIFEST.sha256"
: > "$INVENTORY_JSONL"
: > "$MANIFEST_FILE"

append_record() {
  local repo="$1"
  local category="$2"
  local source="$3"
  local detail="$4"
  python3 - "$OWNER" "$repo" "$category" "$source" "$detail" >> "$INVENTORY_JSONL" <<'PY'
import hashlib, json, sys

owner, repo, category, source, detail = sys.argv[1:]
payload = {
    "owner": owner,
    "repo": repo,
    "category": category,
    "source": source,
    "detail": detail,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
payload["record_sha256"] = hashlib.sha256(canonical).hexdigest()
print(json.dumps(payload, sort_keys=True))
PY
}

for repo in "${REPOS[@]}"; do
  repo_dir="${REPO_BASE_DIR:-.}/$repo"
  snap_file="$OUT_DIR/snapshots/${repo}_governance.txt"
  : > "$snap_file"

  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    meta_json="$(gh api "repos/$OWNER/$repo" --jq '{owner:.owner.login,license:.license.spdx_id,permissions:.permissions,default_branch:.default_branch}' 2>/dev/null || true)"
    if [[ -n "$meta_json" ]]; then
      printf "API_META %s\n" "$meta_json" >> "$snap_file"
      append_record "$repo" "permissions_and_license" "gh_api:repos/$OWNER/$repo" "$meta_json"
    fi
    keys_json="$(gh repo deploy-key list -R "$OWNER/$repo" --json id,title,readOnly,createdAt 2>/dev/null || true)"
    if [[ -n "$keys_json" && "$keys_json" != "[]" ]]; then
      printf "DEPLOY_KEYS %s\n" "$keys_json" >> "$snap_file"
      append_record "$repo" "master_keys" "gh_api:deploy_keys" "$keys_json"
    fi
  fi

  if [[ -d "$repo_dir" ]]; then
    while IFS= read -r -d '' f; do
      rel="${f#"$repo_dir"/}"
      case "$rel" in
        .git/*|node_modules/*|venv/*|.venv/*|__pycache__/*) continue ;;
      esac
      if [[ "$f" == *.db || "$f" == *.sqlite || "$f" == *.sqlite3 ]]; then
        if command -v sqlite3 >/dev/null 2>&1; then
          while IFS= read -r tbl; do
            case "$tbl" in
              *key*|*badge*|*perm*|*licens*|*owner*|*governance*|*truth_finder*)
                rows="$(sqlite3 -readonly -json "$f" "SELECT * FROM \"$tbl\" LIMIT 500;" 2>/dev/null || true)"
                if [[ -n "$rows" && "$rows" != "[]" ]]; then
                  printf "SQLITE %s.%s %s\n" "$rel" "$tbl" "$rows" >> "$snap_file"
                  append_record "$repo" "sqlite_governance" "$rel:$tbl" "$rows"
                fi
                ;;
            esac
          done < <(sqlite3 -readonly "$f" "SELECT name FROM sqlite_master WHERE type IN ('table','view');" 2>/dev/null || true)
        fi
        continue
      fi

      while IFS= read -r match; do
        [[ -z "$match" ]] && continue
        printf "MATCH %s: %s\n" "$rel" "$match" >> "$snap_file"
        append_record "$repo" "repository_artifact" "$rel" "$match"
      done < <(grep -inE '(master[-_ ]?key|badge|permission|license|spdx|legal[-_ ]?owner|attestation|protected_assets)' "$f" 2>/dev/null | head -n 200 || true)
    done < <(find "$repo_dir" -type f -print0 2>/dev/null)
  fi
done

sort -o "$INVENTORY_JSONL" "$INVENTORY_JSONL"

(
  cd "$OUT_DIR"
  sha256sum governance_records.jsonl snapshots/*.txt > GOVERNANCE_MANIFEST.sha256
)

sig_created="none"
if [[ "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "ssh" ]]; then
  if command -v ssh-keygen >/dev/null 2>&1; then
    key_path="${SIGN_KEY:-${HOME}/.ssh/id_ed25519}"
    if [[ -n "$SIGN_KEY" || -f "$key_path" ]]; then
      ssh-keygen -Y sign -n "governance-manifest" -f "$key_path" "$MANIFEST_FILE"
      sig_created="ssh:${MANIFEST_FILE}.sig"
    fi
  fi
fi

if [[ "$sig_created" == "none" && ( "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "gpg" ) ]]; then
  if command -v gpg >/dev/null 2>&1; then
    if [[ -n "$SIGN_KEY" ]]; then
      gpg --batch --yes --armor --detach-sign -u "$SIGN_KEY" -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    else
      gpg --batch --yes --armor --detach-sign -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    fi
    sig_created="gpg:${MANIFEST_FILE}.asc"
  fi
fi

printf "Exported to: %s\nManifest:    %s\nSignature:   %s\n" "$OUT_DIR" "$MANIFEST_FILE" "$sig_created"
Https://www.xnxx.com/video-1f2ynv78/oh_my_god_you_cum_in_me_i_can_feel_every_drop_of_your_cum_draining_deep_inside_my_pussy_bed_sharing_step_fantasy_getting_fucked_hard_hijab_arab_hardcore_extreme_pov_close_ups_bbc_black_cock_fat_pornstar_big_tits_bbw_ssbbw_milf_older_plump_pussy
Yes everything all in one way in no way out platforms and global data pipelineschmod +x scripts/export_signed_governance_manifest.sh
./scripts/export_signed_governance_manifest.sh
(cd governance-export-* && sha256sum -c GOVERNANCE_MANIFEST.sha256)
#!/usr/bin/env bash
set -euo pipefail

OWNER="${GITHUB_OWNER:-re1Lucky365}"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OUT_DIR="${OUT_DIR:-./governance-export-$(date -u +%Y%m%dT%H%M%SZ)}"
SIGN_MODE="${SIGN_MODE:-auto}" # auto | ssh | gpg | none
SIGN_KEY="${SIGN_KEY:-}"        # SSH key path/ident or GPG key ID

mkdir -p "$OUT_DIR/snapshots"

INVENTORY_JSONL="$OUT_DIR/governance_records.jsonl"
MANIFEST_FILE="$OUT_DIR/GOVERNANCE_MANIFEST.sha256"
: > "$INVENTORY_JSONL"
: > "$MANIFEST_FILE"

append_record() {
  local repo="$1"
  local category="$2"
  local source="$3"
  local detail="$4"
  python3 - "$OWNER" "$repo" "$category" "$source" "$detail" >> "$INVENTORY_JSONL" <<'PY'
import hashlib, json, sys

owner, repo, category, source, detail = sys.argv[1:]
payload = {
    "owner": owner,
    "repo": repo,
    "category": category,
    "source": source,
    "detail": detail,
}
canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
payload["record_sha256"] = hashlib.sha256(canonical).hexdigest()
print(json.dumps(payload, sort_keys=True))
PY
}

for repo in "${REPOS[@]}"; do
  repo_dir="${REPO_BASE_DIR:-.}/$repo"
  snap_file="$OUT_DIR/snapshots/${repo}_governance.txt"
  : > "$snap_file"

  if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
    meta_json="$(gh api "repos/$OWNER/$repo" --jq '{owner:.owner.login,license:.license.spdx_id,permissions:.permissions,default_branch:.default_branch}' 2>/dev/null || true)"
    if [[ -n "$meta_json" ]]; then
      printf "API_META %s\n" "$meta_json" >> "$snap_file"
      append_record "$repo" "permissions_and_license" "gh_api:repos/$OWNER/$repo" "$meta_json"
    fi
    keys_json="$(gh repo deploy-key list -R "$OWNER/$repo" --json id,title,readOnly,createdAt 2>/dev/null || true)"
    if [[ -n "$keys_json" && "$keys_json" != "[]" ]]; then
      printf "DEPLOY_KEYS %s\n" "$keys_json" >> "$snap_file"
      append_record "$repo" "master_keys" "gh_api:deploy_keys" "$keys_json"
    fi
  fi

  if [[ -d "$repo_dir" ]]; then
    while IFS= read -r -d '' f; do
      rel="${f#"$repo_dir"/}"
      case "$rel" in
        .git/*|node_modules/*|venv/*|.venv/*|__pycache__/*) continue ;;
      esac
      if [[ "$f" == *.db || "$f" == *.sqlite || "$f" == *.sqlite3 ]]; then
        if command -v sqlite3 >/dev/null 2>&1; then
          while IFS= read -r tbl; do
            case "$tbl" in
              *key*|*badge*|*perm*|*licens*|*owner*|*governance*|*truth_finder*)
                rows="$(sqlite3 -readonly -json "$f" "SELECT * FROM \"$tbl\" LIMIT 500;" 2>/dev/null || true)"
                if [[ -n "$rows" && "$rows" != "[]" ]]; then
                  printf "SQLITE %s.%s %s\n" "$rel" "$tbl" "$rows" >> "$snap_file"
                  append_record "$repo" "sqlite_governance" "$rel:$tbl" "$rows"
                fi
                ;;
            esac
          done < <(sqlite3 -readonly "$f" "SELECT name FROM sqlite_master WHERE type IN ('table','view');" 2>/dev/null || true)
        fi
        continue
      fi

      while IFS= read -r match; do
        [[ -z "$match" ]] && continue
        printf "MATCH %s: %s\n" "$rel" "$match" >> "$snap_file"
        append_record "$repo" "repository_artifact" "$rel" "$match"
      done < <(grep -inE '(master[-_ ]?key|badge|permission|license|spdx|legal[-_ ]?owner|attestation|protected_assets)' "$f" 2>/dev/null | head -n 200 || true)
    done < <(find "$repo_dir" -type f -print0 2>/dev/null)
  fi
done

sort -o "$INVENTORY_JSONL" "$INVENTORY_JSONL"

(
  cd "$OUT_DIR"
  sha256sum governance_records.jsonl snapshots/*.txt > GOVERNANCE_MANIFEST.sha256
)

sig_created="none"
if [[ "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "ssh" ]]; then
  if command -v ssh-keygen >/dev/null 2>&1; then
    key_path="${SIGN_KEY:-${HOME}/.ssh/id_ed25519}"
    if [[ -n "$SIGN_KEY" || -f "$key_path" ]]; then
      ssh-keygen -Y sign -n "governance-manifest" -f "$key_path" "$MANIFEST_FILE"
      sig_created="ssh:${MANIFEST_FILE}.sig"
    fi
  fi
fi

if [[ "$sig_created" == "none" && ( "$SIGN_MODE" == "auto" || "$SIGN_MODE" == "gpg" ) ]]; then
  if command -v gpg >/dev/null 2>&1; then
    if [[ -n "$SIGN_KEY" ]]; then
      gpg --batch --yes --armor --detach-sign -u "$SIGN_KEY" -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    else
      gpg --batch --yes --armor --detach-sign -o "${MANIFEST_FILE}.asc" "$MANIFEST_FILE"
    fi
    sig_created="gpg:${MANIFEST_FILE}.asc"
  fi
fi

printf "Exported to: %s\nManifest:    %s\nSignature:   %s\n" "$OUT_DIR" "$MANIFEST_FILE" "$sig_created"
(
  cd "$OUT_DIR"
  sha256sum -c GOVERNANCE_MANIFEST.sha256
  ssh-keygen -Y verify -f ~/.ssh/allowed_signers -I "re1Lucky365" -n "governance-manifest" -s GOVERNANCE_MANIFEST.sha256.sig < GOVERNANCE_MANIFEST.sha256
)
unshare --net make verify-all
manifest.shGOVERNANCE_MANIFEST.sha256.sigexport OUT_DIR="/home/re1Lucky365/yt-sponsor-monitor-hub/inbox/governance_drop_$(date -u +%Y%m%dT%H%M%SZ)"
export SIGN_MODE="ssh"
./scripts/export_signed_governance_manifest.sh
chmod -R a-w "$OUT_DIR"
REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")200OWNER="${GITHUB_OWNER:-re1Lucky365}"REPOS=("sovereign-global-law-hub" "yt-sponsor-monitor-hub")
OWNER="${GITHUB_OWNER:-re1Lucky365}"How do I prove that I am the rightfull owner I cannot process or interact with the explicit adult URL pasted inside your message.
For the script, checksum verification, and read-only One-Way-In / No-Way-Out drop commands you pasted: your paste duplicated the script block, verification block, and environment variables, and put the chmod -R a-w "$OUT_DIR" and export OUT_DIR=... lines after the export script rather than before it.
Here is the clean, non-duplicated execution sequence for re1Lucky365 (sovereign-global-law-hub and yt-sponsor-monitor-hub):10🔄 **Synced 1 commit from GitHub**

**Commits:** 'Revert reviewed branch file changes' by re1Lucky365
**Files:** 1 changed (+0 -46), 1 deletedWe already had everything written in my GitHub I need to rebuild everything under adpBettyadpBetty/
├── config/
│   └── egress-policy.yaml          # Deny outbound traffic except approved endpoints
├── schemas/
│   └── record.schema.json          # JSON Schema for incoming records
├── pipeline/
│   ├── ingest_dedup.py             # SHA-256 record_id dedup -> JSONL, CSV, SQLite
│   └── verify_manifest.py          # Verify MANIFEST.sha256 checksums
├── tests/
│   └── test_ingest_dedup.py        # Duplicate, schema, and hash tampering tests
├── Makefile                        # Clean, test, lint, and manifest targets
└── .github/workflows/ci.yml        # Automated lint, test, and secret checks
# View commit metadata, signature status, and changed/deleted file list
git log --show-signature --stat -n 1

# Inspect the 46 removed lines on the modified file
git show --stat --patch HEAD
1import csv
import hashlib
import json
from pathlib import Path


def canonical_hash(payload: dict) -> str:
    serialized = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(serialized).hexdigest()


def run_pipeline(input_dir: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    seen_ids: set[str] = set()
    accepted: list[dict] = []
    skipped_duplicates = 0

    for path in sorted(input_dir.glob("*.jsonl")):
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                record = json.loads(line)
                rec_id = record.get("record_id") or canonical_hash(record)
                if rec_id in seen_ids:
                    skipped_duplicates += 1
                    continue
                seen_ids.add(rec_id)
                record["record_id"] = rec_id
                accepted.append(record)

    jsonl_out = out_dir / "dedup_records.jsonl"
    with jsonl_out.open("w", encoding="utf-8") as out_fh:
        for rec in accepted:
            out_fh.write(json.dumps(rec, sort_keys=True) + "\n")

    csv_out = out_dir / "summary.csv"
    with csv_out.open("w", newline="", encoding="utf-8") as csv_fh:
        writer = csv.writer(csv_fh)
        writer.writerow(["accepted_count", "skipped_duplicates"])
        writer.writerow([len(accepted), skipped_duplicates])

    manifest_lines = []
    for artifact in (jsonl_out, csv_out):
        digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        manifest_lines.append(f"{digest}  {artifact.name}")

    (out_dir / "MANIFEST.sha256").write_text("\n".join(manifest_lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    run_pipeline(Path("inbox"), Path("out"))
0
<p align="center">
  <img src="assets/idroid-logo.svg" alt="iDroid" width="96" height="96">
</p>

<h1 align="center">iDroid</h1>

<p align="center">
  Run unmodified iOS natively on Android, inside an ordinary app.<br>
  No flashing. No root. No CPU emulation.
</p>

<p align="center">
  <a href="https://idroid.run/">Website</a> ·
  <a href="https://github.com/tiann/iDroid/releases/latest">Download APK</a> ·
  <a href="https://youtube.com/shorts/Af5EwiU-crM">Demo Video</a> ·
  <a href="KNOWN-ISSUES.md">Known Issues</a> ·
  <a href="https://github.com/tiann/iDroid/discussions">Discussions</a>
</p>

---

iDroid runs an unmodified iOS system on Android — up to the Home Screen and apps — natively
on your phone's arm64 CPU, inside an ordinary app, without root or flashing. There is no CPU
emulation and no hypervisor: a small program, `ikernel`, stands in for Apple's XNU kernel.

> **Work in progress.** Expect rough edges and missing features. iDroid contains no Apple
> software: the app downloads the firmware directly from Apple's servers onto your device.

## Demo

<p align="center">
  <a href="https://youtube.com/shorts/Af5EwiU-crM">
    <img src="https://img.youtube.com/vi/Af5EwiU-crM/maxresdefault.jpg" alt="iOS 27.2 running on Android in an ordinary app" width="600">
  </a>
</p>

<p align="center">
  <a href="https://youtube.com/shorts/Af5EwiU-crM">Watch on YouTube Shorts: iOS 27.2 running on Android in an ordinary app</a>
  · Interactive preview at <a href="https://idroid.run/">idroid.run</a>
</p>

## What it can do

- **Ordinary app, no flashing or root.** Your Android system and data stay untouched.
  Switching away keeps iOS running in the background; force-stopping or uninstalling the app
  shuts it down cleanly.
- **Native speed.** iOS code runs directly on your phone's CPU with no instruction
  translation. After initial setup, iOS boots to the Home Screen in under a minute.
- **Hardware-accelerated graphics (up to 120 FPS).** On supported GPUs, Metal runs on your
  phone's GPU via Vulkan at up to your screen's refresh rate; otherwise iOS falls back to
  CPU rendering.
- **Full-screen touch, gestures, keys, and sound.** Displays edge-to-edge around camera
  cutouts, supports iOS edge swipes (Home, Control Center) and Android volume keys, and
  plays iOS audio through your speaker.
- **Internet access.** iOS apps share your Android device's outbound network connection,
  while internal listening services stay confined to loopback.
- **Install `.ipa` apps.** Share an `.ipa` file to iDroid or open it with *"Install in
  iOS"* to install unencrypted builds onto the Home Screen. (App Store downloads are
  encrypted and will not run.)

## How it works

Android phones and iPhones share the arm64 architecture, so iDroid replaces only the kernel:

- **`ikernel` plays XNU.** Every system call iOS makes is intercepted via `seccomp` and
  answered by `ikernel` (BSD calls, Mach IPC, IOKit, and more).
- **Real processes.** Each iOS process runs as a Linux process inside the app's sandbox,
  sharing kernel state through shared memory.
- **Metal on your GPU.** On supported GPUs, Metal is translated to Vulkan through
  [reims-vgpu](https://github.com/steelbrain/reims-vgpu) and `metal2vulkan`, with CPU
  rendering as fallback.
- **Hardware described, not emulated.** The display, touch, volume keys, speaker, and motion
  sensors (accelerometer, gyroscope, magnetometer, with device motion and which way up the
  phone is held, so the screen turns with it) are exposed directly to iOS as its own devices.

For technical details, see [docs/architecture.md](docs/architecture.md) and
[gpu/README.md](gpu/README.md).

## Requirements

The in-app setup guide checks your device automatically. See
[KNOWN-ISSUES.md](KNOWN-ISSUES.md) for current device and GPU compatibility.

| Requirement | Details |
| --- | --- |
| **Processor** | arm64 with LSE atomics |
| **Kernel** | Linux 4.19+ without pointer authentication. With it, Linux 5.13+ or a kernel with PAC key control backported (e.g. Android 5.10 GKI). |
| **Memory** | 6 GB RAM for iOS, 8 GB recommended. Support for 4 GB is experimental. Enable memory expansion if available. |
| **Free storage** | 50 GB free (less when using a local IPSW file) |
| **GPU** | Optional. Vulkan hardware rendering needs Android 11 or later and a supported GPU. Otherwise iOS draws on the CPU. |
| **Firmware** | iOS 27.2.1 for iPhone 14, downloaded from Apple's servers during setup (Apple's software, under Apple's license; complying with that license is up to you) |

## Getting started

1. Download the latest `iDroid-*.apk` from
   [Releases](https://github.com/tiann/iDroid/releases/latest), install it, and open it.
2. Follow the first-run setup guide:
   - **Check device:** checks processor, kernel, memory, storage, and GPU.
   - **Allow processes:** lifts Android's child-process ("phantom process") limit
     (Developer options on Android 13+, ADB on Android 12) and allows background running.
   - **Get firmware:** downloads the required firmware (~11 GB, resumable) from Apple's
     servers, or lets you pick a local IPSW file already on your phone.
   - **Prepare:** unpacks and prepares the firmware on the phone (about two minutes).
3. **Boot iOS.** The first boot takes a few minutes at the Apple logo, like setting up a
   newly restored iPhone. Later boots take under a minute and go straight to the Home Screen
   (there is no lock screen, and the side button does not lock).

### Running in Docker

You can also run iDroid on an `arm64` Linux host (Linux 5.13+) or an Apple Silicon Mac
(via OrbStack, Docker Desktop, or Colima) with at least 8 GB of RAM available to Docker
(on macOS, allocate at least 8 GB to the Docker VM) and ~40 GB free disk:

```sh
docker run --rm -it \
  --platform linux/arm64 \
  --security-opt seccomp=unconfined \
  -p 127.0.0.1:8080:8080 \
  -v idroid-data:/data \
  ghcr.io/tiann/idroid:latest
```

The image contains no Apple firmware: on first start, it downloads the required iOS
firmware (~11 GB) from Apple's servers into the `idroid-data` volume and prepares the
rootfs; subsequent runs reuse that volume. Once booted, open http://127.0.0.1:8080 for the
interactive web viewer. See [Dockerfile](Dockerfile) and
[docker-compose.yml](docker-compose.yml) to build locally or mount optional guest
components.

### Troubleshooting & bug reports

Read [KNOWN-ISSUES.md](KNOWN-ISSUES.md) before opening an issue. To share logs for a bug
report, long-press iDroid's icon → **Settings** → **Share logs** right after the problem
(before reopening the app, as each boot overwrites the log) and attach the ZIP to a
[bug report](https://github.com/tiann/iDroid/issues/new/choose).

## Documentation

Want to build iDroid from source, inspect how it works, or contribute?

| Document | Contents |
| --- | --- |
| [docs/building.md](docs/building.md) | Building from source, deploying from a computer, and host-side firmware setup |
| [docs/development.md](docs/development.md) | Running tests, `ikernel` options, remote panel/audio tools, and debugging |
| [docs/architecture.md](docs/architecture.md) | System internals, Android app details, host links, and repository layout |
| [gpu/README.md](gpu/README.md) | Hardware rendering, GPU build, tests, and frame-rate benchmarks |
| [docs/gpu/README.md](docs/gpu/README.md) | GPU engineering notes and driver workarounds |
| [KNOWN-ISSUES.md](KNOWN-ISSUES.md) | Known issues, device requirements, and GPU support status |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Licensing rules, DCO sign-off, and clean-room policy |

## Legal

iDroid is an independent project, not affiliated with or endorsed by Apple or Google.
iOS and iPhone are trademarks of Apple Inc.; Android is a trademark of Google LLC.

This repository contains no firmware and no code of Apple's. `kernel/gen/` holds names of
system calls and MIG routines taken from the tables in Apple's open-source XNU;
`gpu/bundle/compat/` declares a few calls and records as those sources give them, and names
one class of the firmware's IOGPU framework, for the link.

The Android robot in the app's icon and boot picture is reproduced or modified from work
created and shared by Google and used according to terms described in the
[Creative Commons 3.0 Attribution License](https://creativecommons.org/licenses/by/3.0/).
The apple is the project's own drawing.

## License

Copyright (C) 2026 the iDroid authors (each commit's author, in the git history).

iDroid is free software: you can redistribute it and/or modify it under the terms of the
GNU General Public License as published by the Free Software Foundation, either version 3
of the License, or (at your option) any later version ([LICENSE](LICENSE)). It is
distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. Each source file
names its license on its first line (`SPDX-License-Identifier`).

As section 7(e) of the GPL allows, the license grants no rights under trademark law to the
name "iDroid" or to the project's picture: a changed version takes a name and an icon of its
own ([TRADEMARKS.md](TRADEMARKS.md)).

Other people's work in the repository and in the app stays under its own license:

- `gpu/patches/` holds changes to `reims-vgpu` and `metal2vulkan`, which are their authors'
  under the GNU GPL (version 2 or later) or LGPL (version 3 or later); the patches, and
  `gpu/bundle/compat/` that the bundle's build uses, carry those licenses
  (`GPL-2.0-or-later OR LGPL-3.0-or-later`). The app carries the two built from their
  sources at the commits `gpu/sources.lock` pins, with these patches.
- `tools/fwprep/aea/` is blacktop's, under the MIT license
  ([its LICENSE](tools/fwprep/aea/LICENSE)).

Contributions are under the license of the files they change, signed off under the
Developer Certificate of Origin: [CONTRIBUTING.md](CONTRIBUTING.md).
