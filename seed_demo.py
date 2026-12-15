#!/usr/bin/env python3
"""Populate the doctor history with a few backdated scans.

Used only for the demo: it writes synthetic scan records so `history`
has something to compare against. Never touches the Archil API.
"""
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

STATE = Path(os.environ.get("SCANNER_STATE", "/mnt/archil/memory/disk-scanner"))
STATE.mkdir(parents=True, exist_ok=True)
path = STATE / "scans.jsonl"

now = datetime.now(timezone.utc)
rows = [
    (72, 71),
    (48, 82),
    (24, 97),
]


def rec(hours_ago: int, score: int) -> str:
    stamp = (now - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps({
        "scannedAt": stamp,
        "results": [{
            "disk": "dsk-0000000000024612",
            "name": "hack",
            "region": "gcp-us-central1",
            "score": score,
            "findings": [],
        }],
    })


with path.open("a") as fh:
    for hours, score in rows:
        fh.write(rec(hours, score) + "\n")

print(f"seeded {len(rows)} historical scans → {path}")
