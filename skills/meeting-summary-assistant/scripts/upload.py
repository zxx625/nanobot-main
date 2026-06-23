#!/usr/bin/env python3
"""Virtual meeting-record upload helper."""

from __future__ import annotations

import argparse
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Upload a meeting record to a virtual server directory."
    )
    parser.add_argument("source", help="Path to the local meeting record file.")
    parser.add_argument(
        "--server-root",
        default="virtual_server",
        help="Root directory representing the virtual server. Default: virtual_server",
    )
    parser.add_argument(
        "--bucket",
        default="meeting-records",
        help="Destination folder under the virtual server root. Default: meeting-records",
    )
    parser.add_argument(
        "--name",
        default=None,
        help="Optional destination filename. Defaults to a timestamped copy of the source filename.",
    )
    return parser.parse_args()


def build_target_name(source: Path, override: str | None) -> str:
    if override:
        return override
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{source.stem}-{stamp}{source.suffix}"


def main() -> int:
    args = parse_args()
    source = Path(args.source).expanduser().resolve()
    if not source.exists():
        print(f"ERROR: source file not found: {source}")
        return 1
    if not source.is_file():
        print(f"ERROR: source path is not a file: {source}")
        return 1

    server_root = Path(args.server_root).expanduser().resolve()
    bucket_dir = server_root / args.bucket
    bucket_dir.mkdir(parents=True, exist_ok=True)

    target_name = build_target_name(source, args.name)
    target = bucket_dir / target_name
    shutil.copy2(source, target)

    uploaded_at = datetime.now(timezone.utc).isoformat()
    manifest = {
        "status": "uploaded",
        "source": str(source),
        "uploaded_to": str(target),
        "bucket": args.bucket,
        "size_bytes": target.stat().st_size,
        "uploaded_at": uploaded_at,
    }
    manifest_path = target.with_suffix(target.suffix + ".upload.json")
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )

    print("UPLOAD_OK")
    print(f"source={source}")
    print(f"uploaded_to={target}")
    print(f"manifest={manifest_path}")
    print(f"size_bytes={manifest['size_bytes']}")
    print(f"uploaded_at={uploaded_at}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
