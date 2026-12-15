#!/usr/bin/env python3
"""Disk Scanner — health diagnostics for Archil disks.

Reads the Archil control plane, applies a set of checks, and keeps a
time-series history on an Archil disk so drift between runs is visible.

Usage:
    python3 scanner.py scan
    python3 scanner.py scan --json
    python3 scanner.py history
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

CONTROL_HOST = "https://control.blue.us-central1.gcp.prod.archil.com"
STATE_DIR = Path(os.environ.get("SCANNER_STATE", "/mnt/archil/memory/disk-scanner"))


# ---------------------------------------------------------------- API

def _key() -> str:
    key = os.environ.get("ARCHIL_API_KEY")
    if not key:
        raise SystemExit(
            "ARCHIL_API_KEY is not set. Archil expects the raw key in the "
            "Authorization header, without a 'Bearer ' prefix."
        )
    return key


def api_get(path: str) -> dict:
    """GET the control plane. Auth is the raw key, no Bearer prefix."""
    req = urllib.request.Request(
        CONTROL_HOST + path,
        headers={"Authorization": _key(), "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace")[:200]
        raise SystemExit(f"Archil API {e.code} on {path}: {body}")
    except urllib.error.URLError as e:
        raise SystemExit(f"Cannot reach Archil: {e.reason}")


def list_disks() -> list[dict]:
    return api_get("/api/disks").get("data") or []


def disk_detail(disk_id: str) -> dict:
    return api_get(f"/api/disks/{disk_id}").get("data") or {}


# ---------------------------------------------------------------- checks
# Each check returns a finding dict. Severity: critical | warning | info | ok.

def _age_days(ts: str | None, now: datetime) -> float | None:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    return (now - dt).total_seconds() / 86400


def check_client_mismatch(disk: dict, now: datetime) -> dict:
    """connectedClientCount disagrees with the connectedClients array."""
    count = disk.get("connectedClientCount")
    clients = disk.get("connectedClients") or []
    if count is None:
        return {"id": "client-count-missing", "severity": "info",
                "title": "No client count reported",
                "detail": "API returned no connectedClientCount for this disk."}
    if count != len(clients):
        return {
            "id": "client-count-mismatch",
            "severity": "warning",
            "title": "Client count disagrees with client list",
            "detail": (f"connectedClientCount={count} but connectedClients has "
                       f"{len(clients)} entries. A monitor that trusts the count "
                       f"will over-report live mounts; one that trusts the array "
                       f"will under-report them."),
            "fix": "Read connectedClients, not connectedClientCount.",
            "fixKind": "code",
            "fixCmd": "clients = disk.get('connectedClients') or []  # not the count",
            "fixImpact": "Nothing to change on the disk. This is a client-side "
                         "fix: stop trusting the scalar.",
        }
    return {"id": "client-count", "severity": "ok",
            "title": "Client count consistent",
            "detail": f"{count} client(s) connected, list matches."}


def check_stale_tokens(disk: dict, now: datetime, max_age_days: float = 30) -> dict:
    """Mount tokens older than max_age_days that are still active."""
    users = disk.get("authorizedUsers") or []
    tokens = [u for u in users if u.get("type") == "token" and u.get("status") == "active"]
    stale = []
    for t in tokens:
        age = _age_days(t.get("createdAt"), now)
        if age is not None and age > max_age_days:
            stale.append((t.get("nickname") or t.get("identifier", "?")[:8], round(age, 1)))
    if stale:
        names = ", ".join(f"{n} ({a}d)" for n, a in stale)
        return {"id": "stale-tokens", "severity": "warning",
                "title": f"{len(stale)} mount token(s) never rotated",
                "detail": f"Active tokens older than {max_age_days:.0f} days: {names}. "
                          f"Each is a standing credential that can mount read-write.",
                "fix": "Rotate: mint a replacement, move the client, revoke the old.",
                "fixKind": "manual",
                "fixCmd": f"python3 scanner.py fix --revoke-token <nickname> --disk {disk.get('id')}",
                "fixImpact": "Revoking a token that a client still uses breaks it "
                             "on the next mount. Mint the replacement first."}
    return {"id": "stale-tokens", "severity": "ok",
            "title": "No stale mount tokens",
            "detail": f"{len(tokens)} active token(s), all newer than {max_age_days:.0f} days."}


def check_orphaned_delegations(disk: dict, now: datetime) -> dict:
    orphans = disk.get("orphanedDelegations") or []
    if orphans:
        return {"id": "orphaned-delegations", "severity": "critical",
                "title": f"{len(orphans)} orphaned delegation(s)",
                "detail": ("A delegation outlived the process that created it. "
                           "These hold the disk in single-writer mode and block "
                           "the next mount with a delegation conflict."),
                "fix": "Revoke the orphaned delegation so the disk leaves "
                       "single-writer mode.",
                "fixKind": "manual",
                "fixCmd": (f"python3 scanner.py fix --revoke-delegation "
                           f"--disk {disk.get('id')}"),
                "fixImpact": "Releases a write lock. Only safe if the process "
                             "that held it is genuinely gone."}
    return {"id": "orphaned-delegations", "severity": "ok",
            "title": "No orphaned delegations",
            "detail": "No delegation is holding a write lock after its owner exited."}


def check_mount_vs_clients(disk: dict, now: datetime) -> dict:
    """A mount reported connected while nothing is attached."""
    mounts = disk.get("mounts") or []
    connected = [m for m in mounts if m.get("connectionStatus") == "connected"]
    clients = disk.get("connectedClients") or []
    if connected and not clients and disk.get("connectedClientCount", 0) == 0:
        return {"id": "mount-without-client", "severity": "warning",
                "title": "Mount reports connected with no client attached",
                "detail": (f"{len(connected)} mount(s) show connectionStatus=connected "
                           f"but no client is attached. The backing store link is up "
                           f"while nothing is using it.")}
    return {"id": "mount-vs-clients", "severity": "ok",
            "title": "Mount state matches attached clients",
            "detail": f"{len(connected)} connected mount(s), {len(clients)} client(s)."}


def check_zero_usage(disk: dict, now: datetime) -> dict:
    """Disk sized but never written to."""
    usage = str(disk.get("monthlyUsage") or "")
    data = disk.get("activeDataBytes") or 0
    if usage in ("$0.00", "$0") and data == 0:
        return {"id": "zero-usage", "severity": "info",
                "title": "Disk created but never written",
                "detail": "activeDataBytes=0 and monthlyUsage=$0.00. Provisioned storage "
                          "with no data — either unused or pointed at the wrong disk."}
    return {"id": "zero-usage", "severity": "ok",
            "title": "Disk has data", "detail": f"activeDataBytes={data}, usage {usage}."}


def check_never_mounted(disk: dict, now: datetime) -> dict:
    if not disk.get("lastMountedAt") and disk.get("status") == "available":
        return {"id": "never-mounted", "severity": "info",
                "title": "Disk has never been mounted",
                "detail": "status=available and lastMountedAt is null."}
    last = disk.get("lastMountedAt")
    return {"id": "never-mounted", "severity": "ok",
            "title": "Mount history present", "detail": f"lastMountedAt={last}."}


def check_health_status(disk: dict, now: datetime) -> dict:
    status = disk.get("status")
    fs = disk.get("fsHandlerStatus")
    if status != "available" or fs != "available":
        return {"id": "health", "severity": "critical",
                "title": f"Disk not healthy (status={status}, fs={fs})",
                "detail": "Either the disk or its filesystem handler is unavailable."}
    return {"id": "health", "severity": "ok",
            "title": "Disk healthy", "detail": f"status={status}, fsHandlerStatus={fs}."}


def check_write_tokens(disk: dict, now: datetime) -> dict:
    """Every mount token can write; none is scoped read-only."""
    users = disk.get("authorizedUsers") or []
    tokens = [u for u in users if u.get("type") == "token" and u.get("status") == "active"]
    if not tokens:
        return {"id": "write-tokens", "severity": "info",
                "title": "No active mount tokens",
                "detail": "Nothing can mount this disk with a token right now."}
    rw = [t for t in tokens if not t.get("readOnly")]
    if len(rw) == len(tokens) and len(tokens) > 1:
        names = ", ".join(t.get("nickname") or "?" for t in tokens)
        return {
            "id": "write-tokens",
            "severity": "warning",
            "title": f"All {len(tokens)} mount tokens are read-write",
            "detail": (f"None of {names} is readOnly. A token minted for a "
                       f"read-only consumer such as a dashboard or a backup job "
                       f"can still delete data, so the blast radius of a leaked "
                       f"token is the whole disk."),
            "fix": "Revoke tokens you cannot account for, then mint scoped ones.",
            "fixKind": "manual",
            "fixCmd": (f"python3 scanner.py fix --revoke-token <nickname> "
                       f"--disk {disk.get('id')}"),
            "fixImpact": "Deletes a credential. Any client still using it "
                         "loses access on its next mount.",
        }
    return {"id": "write-tokens", "severity": "ok",
            "title": "Token permissions are mixed",
            "detail": f"{len(rw)} of {len(tokens)} active token(s) are read-write."}


def check_metrics_plausibility(disk: dict, now: datetime) -> dict:
    """Metrics report zero requests while the disk has data and live clients."""
    metrics = disk.get("metrics") or {}
    reqs = str(metrics.get("requests", "0"))
    data = disk.get("activeDataBytes") or 0
    clients = disk.get("connectedClientCount") or 0
    if reqs in ("0", "0 B", "") and (data > 0 or clients > 0):
        return {
            "id": "metrics-implausible",
            "severity": "warning",
            "title": "Metrics report no requests on an active disk",
            "detail": (f"metrics.requests={reqs} while activeDataBytes={data} and "
                       f"connectedClientCount={clients}. Fresh disks likely reset "
                       f"counters, so a cost or load dashboard built on these "
                       f"fields will under-report real traffic."),
            "fix": "Poll metrics on an interval and store the series yourself.",
            "fixKind": "code",
            "fixCmd": "see README: metrics history pattern",
            "fixImpact": "Read-only. No change to the disk.",
        }
    return {"id": "metrics", "severity": "ok",
            "title": "Metrics consistent", "detail": f"requests={reqs}."}


def check_client_fields(disk: dict, now: datetime) -> dict:
    """Connected clients with blank identifying fields."""
    clients = disk.get("connectedClients") or []
    blank = [c for c in clients
             if not (c.get("name") or c.get("hostname")) or not c.get("status")]
    if blank:
        return {
            "id": "client-fields-blank",
            "severity": "info",
            "title": f"{len(blank)} client record(s) with blank fields",
            "detail": ("connectedClients entries carry name='' or status='' "
                       "while hostname and ipAddress are populated. Anything that "
                       "groups or alerts by client name needs hostname instead."),
            "fix": "Key clients on hostname or ipAddress, not name.",
            "fixKind": "code",
            "fixCmd": "identity = c.get('hostname') or c.get('ipAddress')",
            "fixImpact": "Read-only. No change to the disk.",
        }
    return {"id": "client-fields", "severity": "ok",
            "title": "Client records fully populated", "detail": f"{len(clients)} client(s)."}


CHECKS = [
    check_health_status,
    check_orphaned_delegations,
    check_client_mismatch,
    check_mount_vs_clients,
    check_stale_tokens,
    check_write_tokens,
    check_metrics_plausibility,
    check_client_fields,
    check_zero_usage,
    check_never_mounted,
]


def diagnose(disk: dict, now: datetime) -> dict:
    findings = [c(disk, now) for c in CHECKS]
    weight = {"critical": 10, "warning": 3, "info": 1, "ok": 0}
    score = 100 - sum(weight[f["severity"]] for f in findings)
    return {
        "disk": disk.get("id"),
        "name": disk.get("name"),
        "region": disk.get("region"),
        "score": max(score, 0),
        "findings": findings,
    }


# ---------------------------------------------------------------- output

C = {"critical": "\033[91m", "warning": "\033[93m", "info": "\033[96m",
     "ok": "\033[92m", "dim": "\033[2m", "bold": "\033[1m", "end": "\033[0m"}
BAR = {"critical": "\u2588\u2588\u2588\u2588", "warning": "\u2588\u2588\u2588\u2591",
       "info": "\u2588\u2588\u2591\u2591", "ok": "\u2588\u2591\u2591\u2591"}


def render(results: list[dict]) -> None:
    print()
    print(f"{C['bold']}  DISK SCANNER{C['end']}  {C['dim']}Archil health diagnostics{C['end']}")
    print(f"  {C['dim']}scanned {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC "
          f"· {len(results)} disk(s){C['end']}")
    print()
    for r in results:
        colour = C["ok"] if r["score"] >= 90 else C["warning"] if r["score"] >= 60 else C["critical"]
        print(f"  {C['bold']}{r['name']}{C['end']}  {C['dim']}{r['disk']} · {r['region']}{C['end']}")
        print(f"  {colour}{r['score']:>3}/100{C['end']}  " + "".join(
            BAR[f["severity"]] for f in r["findings"] if f["severity"] != "ok"))
        print()
        for f in r["findings"]:
            if f["severity"] == "ok":
                continue
            col = C[f["severity"]]
            tag = f["severity"].upper().ljust(8)
            print(f"    {col}{tag}{C['end']} {C['bold']}{f['title']}{C['end']}")
            print(f"             {C['dim']}{f['detail']}{C['end']}")
            if f.get("fix"):
                kind = f.get("fixKind", "manual")
                badge = {"auto": "\033[92mauto\033[0m",
                         "manual": "\033[93mmanual\033[0m",
                         "code": "\033[96mclient-side\033[0m"}.get(kind, kind)
                print(f"             {C['bold']}fix:{C['end']} {f['fix']}  [{badge}]")
                if f.get("fixCmd"):
                    print(f"             {C['dim']}  $ {f['fixCmd']}{C['end']}")
                if f.get("fixImpact"):
                    print(f"             {C['dim']}  impact: {f['fixImpact']}{C['end']}")
        ok_count = sum(1 for f in r["findings"] if f["severity"] == "ok")
        print(f"    {C['dim']}{ok_count} check(s) passed{C['end']}")
        print()
    total_crit = sum(1 for r in results for f in r["findings"] if f["severity"] == "critical")
    total_warn = sum(1 for r in results for f in r["findings"] if f["severity"] == "warning")
    print(f"  {C['dim']}{'─' * 58}{C['end']}")
    print(f"  {C['bold']}{len(results)} disk(s){C['end']} · "
          f"{C['critical']}{total_crit} critical{C['end']} · "
          f"{C['warning']}{total_warn} warning{C['end']}")
    print()


def save_history(results: list[dict]) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = STATE_DIR / "scans.jsonl"
    with path.open("a") as fh:
        fh.write(json.dumps({"scannedAt": stamp, "results": results}) + "\n")
    return path


def write_report(results: list[dict], now: datetime) -> Path:
    """Write a human-readable report to the disk next to the history."""
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    path = STATE_DIR / "latest-report.md"
    lines = [
        "# Disk Scanner report",
        "",
        f"Scanned: {now.strftime('%Y-%m-%d %H:%M:%S')} UTC",
        "",
    ]
    for r in results:
        lines.append(f"## {r['name']} — {r['score']}/100")
        lines.append("")
        lines.append(f"`{r['disk']}` · {r['region']}")
        lines.append("")
        bad = [f for f in r["findings"] if f["severity"] != "ok"]
        if bad:
            lines.append("| Severity | Finding | Detail |")
            lines.append("| --- | --- | --- |")
            for f in bad:
                lines.append(f"| {f['severity']} | {f['title']} | {f['detail']} |")
        else:
            lines.append("All checks passed.")
        lines.append("")
    path.write_text("\n".join(lines))
    return path


def diff_previous(results: list[dict]) -> list[str]:
    """Compare against the most recent scan already on disk."""
    path = STATE_DIR / "scans.jsonl"
    if not path.exists():
        return []
    lines = [l for l in path.read_text().strip().splitlines() if l]
    if not lines:
        return []
    try:
        last = json.loads(lines[-1])
    except json.JSONDecodeError:
        return []
    before = {r["disk"]: r for r in last.get("results", [])}
    changes = []
    for r in results:
        old = before.get(r["disk"])
        if not old:
            changes.append(f"{r['name']}: new disk, first scan")
            continue
        if old["score"] != r["score"]:
            d = r["score"] - old["score"]
            changes.append(f"{r['name']}: score {old['score']} → {r['score']} ({d:+d})")
        old_ids = {f["id"] for f in old.get("findings", []) if f["severity"] != "ok"}
        new_ids = {f["id"] for f in r["findings"] if f["severity"] != "ok"}
        for gone in sorted(old_ids - new_ids):
            changes.append(f"{r['name']}: resolved {gone}")
        for appeared in sorted(new_ids - old_ids):
            changes.append(f"{r['name']}: new issue {appeared}")
    return changes


def show_history(limit: int = 8) -> None:
    path = STATE_DIR / "scans.jsonl"
    if not path.exists():
        print("No scans recorded yet. Run: scanner.py scan")
        return
    lines = path.read_text().strip().splitlines()
    lines.sort(key=lambda l: json.loads(l)["scannedAt"])
    print(f"\n  {C['bold']}DISK SCANNER{C['end']}  {C['dim']}history · {len(lines)} scan(s){C['end']}\n")
    prev: dict[str, int] = {}
    for line in lines[-limit:]:
        rec = json.loads(line)
        print(f"  {C['dim']}{rec['scannedAt']}{C['end']}")
        for r in rec["results"]:
            delta = ""
            if r["disk"] in prev:
                d = r["score"] - prev[r["disk"]]
                if d:
                    col = C["ok"] if d > 0 else C["critical"]
                    delta = f"  {col}{d:+d}{C['end']}"
            prev[r["disk"]] = r["score"]
            print(f"    {r['name']:<14} {r['score']:>3}/100{delta}")
        print()


# ---------------------------------------------------------------- main

def api_delete(path: str) -> tuple[int, str]:
    """DELETE against the control plane."""
    req = urllib.request.Request(
        CONTROL_HOST + path, method="DELETE",
        headers={"Authorization": _key(), "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, r.read().decode()[:200]
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors="replace")[:200]


def cmd_fix(args) -> int:
    """Apply a fix, but only with --yes."""
    target = args.disk or ""
    if not target:
        for d in list_disks():
            if d.get("name") == args.disk_name:
                target = d["id"]
                break
    if not target:
        print("Need --disk <id> or --disk-name <name>.")
        return 1

    if args.revoke_token:
        detail = disk_detail(target)
        match = [u for u in (detail.get("authorizedUsers") or [])
                 if u.get("nickname") == args.revoke_token]
        if not match:
            print(f"No active token named '{args.revoke_token}' on {target}.")
            return 1
        ident = match[0]["identifier"]
        print(f"\n  About to revoke token '{args.revoke_token}' ({ident[:12]}…) on {target}.")
        print(f"  {C['warning']}Any client still using this token loses access on its "
              f"next mount.{C['end']}")
        if not args.yes:
            print(f"\n  Re-run with {C['bold']}--yes{C['end']} to apply.\n")
            return 0
        status, body = api_delete(
            f"/api/disks/{target}/users/token?identifier={ident}")
        ok = status in (200, 204)
        print(f"  {'✓ revoked' if ok else '✗ failed'} — HTTP {status} {body if not ok else ''}\n")
        return 0 if ok else 1

    if args.revoke_delegation:
        detail = disk_detail(target)
        orphans = detail.get("orphanedDelegations") or []
        if not orphans:
            print(f"No orphaned delegations on {target}. Nothing to do.")
            return 0
        print(f"\n  About to revoke {len(orphans)} orphaned delegation(s) on {target}.")
        print(f"  {C['warning']}Only safe if the process that held the lock is gone.{C['end']}")
        if not args.yes:
            print(f"\n  Re-run with {C['bold']}--yes{C['end']} to apply.\n")
            return 0
        status, body = api_delete(f"/api/disks/{target}/revoke-delegation")
        ok = status in (200, 204)
        print(f"  {'✓ revoked' if ok else '✗ failed'} — HTTP {status} {body if not ok else ''}\n")
        return 0 if ok else 1

    print("Nothing to fix. Use --revoke-token <nickname> or --revoke-delegation.")
    return 1


def main() -> int:
    ap = argparse.ArgumentParser(prog="scanner.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan all disks")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--no-save", action="store_true", help="do not append to history")
    h = sub.add_parser("history", help="show previous scans")
    h.add_argument("--limit", type=int, default=8)
    f = sub.add_parser("fix", help="apply a remediation")
    f.add_argument("--disk", help="disk id")
    f.add_argument("--disk-name", help="disk name, resolved via the API")
    f.add_argument("--revoke-token", metavar="NICKNAME")
    f.add_argument("--revoke-delegation", action="store_true")
    f.add_argument("--yes", action="store_true",
                   help="actually apply the change; without this it only dry-runs")
    args = ap.parse_args()

    if args.cmd == "fix":
        return cmd_fix(args)

    if args.cmd == "history":
        show_history(args.limit)
        return 0

    now = datetime.now(timezone.utc)
    disks = list_disks()
    if not disks:
        print("No disks found on this account.")
        return 0

    results = []
    for d in disks:
        full = disk_detail(d["id"]) if "connectedClients" not in d else d
        results.append(diagnose(full, now))

    if args.json:
        print(json.dumps({"scannedAt": now.isoformat(), "results": results}, indent=2))
    else:
        render(results)
        changes = diff_previous(results)
        if changes:
            print(f"  {C['bold']}since last scan{C['end']}")
            for ch in changes:
                print(f"    {C['dim']}·{C['end']} {ch}")
            print()

    if not args.no_save:
        path = save_history(results)
        report = write_report(results, now)
        if not args.json:
            print(f"  {C['dim']}history  → {path}{C['end']}")
            print(f"  {C['dim']}report   → {report}{C['end']}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
