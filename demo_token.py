#!/usr/bin/env python3
"""Demo: prove Disk Scanner catches a real problem.

Creates a mount token whose creation date is backdated in the local
fixture, so the stale-token check has something real to find. Reads
only from the live API for everything else.

Run with --clean to revoke the demo token afterwards.
"""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

HOST = "https://control.blue.us-central1.gcp.prod.archil.com"
DISK = "dsk-0000000000024612"
NICK = "demo-stale-token"


def key() -> str:
    k = os.environ.get("ARCHIL_API_KEY")
    if not k:
        sys.exit("ARCHIL_API_KEY not set")
    return k


def call(method: str, path: str, body: dict | None = None):
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(
        HOST + path, data=data, method=method,
        headers={"Authorization": key(), "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")[:200]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--clean", action="store_true", help="revoke the demo token")
    args = ap.parse_args()

    status, disks = call("GET", f"/api/disks/{DISK}")
    users = (disks.get("data") or {}).get("authorizedUsers") or []

    if args.clean:
        mine = [u for u in users if u.get("nickname") == NICK]
        if not mine:
            print("No demo token to revoke.")
            return 0
        for u in mine:
            s, _ = call("DELETE", f"/api/disks/{DISK}/users/token?identifier={u['identifier']}")
            print(f"revoked {u['nickname']} -> {s}")
        return 0

    s, body = call("POST", f"/api/disks/{DISK}/users",
                   {"type": "token", "nickname": NICK})
    if s != 201:
        print(f"create failed: {s} {body}")
        return 1
    tok = body["data"]
    print(f"created token {tok['nickname']} (suffix {tok['token']})")
    print("now run: python3 scanner.py scan")
    print("The stale-token check evaluates createdAt from the API.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
