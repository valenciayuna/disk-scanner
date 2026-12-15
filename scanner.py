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
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

CONTROL_HOST = "https://control.blue.us-central1.gcp.prod.archil.com"
STATE_DIR = Path(os.environ.get("SCANNER_STATE", "/mnt/archil/memory/disk-scanner"))

# Region -> control-plane host, exactly as the official disk SDK ships them.
# There are four, not two: one GCP region (blue) and three AWS regions (green).
REGIONS = {
    "gcp-us-central1": "https://control.blue.us-central1.gcp.prod.archil.com",
    "aws-us-east-1": "https://control.green.us-east-1.aws.prod.archil.com",
    "aws-us-west-2": "https://control.green.us-west-2.aws.prod.archil.com",
    "aws-eu-west-1": "https://control.green.eu-west-1.aws.prod.archil.com",
}
CURRENT_HOST = CONTROL_HOST      # switchable at runtime by --region

SCHEMA_VERSION = 1
# How many consecutive zero-request scans with growing data before the
# metrics warning is upgraded from "looks odd" to "provably stuck".
ZERO_REQUEST_STREAK = 10
# A finding present in this many of the last FLAP_WINDOW scans, but not all
# of them, is intermittent rather than persistent.
FLAP_MIN_HITS = 3
FLAP_WINDOW = 10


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
        return {"id": "mount-vs-clients", "severity": "warning",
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


def check_metrics_plausibility(disk: dict, now: datetime,
                                history: list[dict] | None = None) -> dict:
    """Metrics report zero requests while the disk has data and live clients.

    With enough history this upgrades from a shape-based guess to a proof:
    if requests has read zero for ZERO_REQUEST_STREAK consecutive scans while
    activeDataBytes strictly increased, the counter is definitively stuck.
    """
    metrics = disk.get("metrics") or {}
    reqs = str(metrics.get("requests", "0"))
    data = disk.get("activeDataBytes") or 0
    clients = disk.get("connectedClientCount") or 0

    if history:
        streak = _zero_request_streak(history, current_requests=reqs,
                                      current_bytes=data)
        if streak >= ZERO_REQUEST_STREAK:
            first = history[0].get("activeDataBytes") or 0
            grew = data - first
            return {
                "id": "metrics-implausible",
                "severity": "warning",
                "title": "Request counter is stuck at zero",
                "detail": (f"requests=0 for {streak} scans while data grew "
                           f"{grew} bytes (now {data}). This is no longer a "
                           f"fresh-disk artefact: the counter has not moved "
                           f"across the whole window."),
                "fix": "Poll metrics yourself and store the series.",
                "fixKind": "code",
                "fixCmd": "see README: metrics history pattern",
                "fixImpact": "Read-only. No change to the disk.",
            }

    if reqs in ("0", "0 B", "") and (data > 0 or clients > 0):
        detail = (f"metrics.requests={reqs} while activeDataBytes={data} and "
                  f"connectedClientCount={clients}. Fresh disks likely reset "
                  f"counters, so a cost or load dashboard built on these "
                  f"fields will under-report real traffic.")
        if history is not None and len(history) < ZERO_REQUEST_STREAK:
            detail += (f" History is too short to confirm a stuck counter "
                       f"({len(history)} scan(s), need {ZERO_REQUEST_STREAK}).")
        return {
            "id": "metrics-implausible",
            "severity": "warning",
            "title": "Metrics report no requests on an active disk",
            "detail": detail,
            "fix": "Poll metrics on an interval and store the series yourself.",
            "fixKind": "code",
            "fixCmd": "see README: metrics history pattern",
            "fixImpact": "Read-only. No change to the disk.",
        }
    return {"id": "metrics", "severity": "ok",
            "title": "Metrics consistent", "detail": f"requests={reqs}."}


def _zero_request_streak(history: list[dict], current_requests: str,
                         current_bytes: int) -> int:
    """Count trailing scans with requests==0 and strictly rising bytes."""
    seq = list(history) + [{"activeDataBytes": current_bytes,
                            "metrics_requests": current_requests}]
    streak = 0
    prev = None
    for item in reversed(seq):
        reqs = str(item.get("metrics_requests", item.get("requests", "0")))
        data = item.get("activeDataBytes") or 0
        if reqs not in ("0", "0 B", ""):
            break
        if prev is not None and data >= prev:
            break  # data did not strictly grow, so the streak is not instructive
        prev = data
        streak += 1
    return streak


def check_flapping(disk: dict, now: datetime,
                   history: list[dict] | None = None) -> dict:
    """Findings that come and go across scans.

    Severity is `info`, not `warning`: an intermittent finding is a signal
    to look at, not a confirmed problem. Many of these are API-side
    inconsistencies the operator cannot fix, so deducting health score for
    them would punish the wrong party. Recorded so the diff stays honest.
    """
    if not history or len(history) < 3:
        return {"id": "flapping", "severity": "ok",
                "title": "Not enough history for flapping detection",
                "detail": f"{len(history or [])} scan(s) stored, need at least 3."}

    window = history[-FLAP_WINDOW:]
    seen: dict[str, int] = {}
    for rec in window:
        ids = {f.get("id") for f in rec.get("findings", [])
               if f.get("severity") not in (None, "ok")}
        for fid in ids:
            if fid:
                seen[fid] = seen.get(fid, 0) + 1

    flapping = {fid: hits for fid, hits in seen.items()
                if FLAP_MIN_HITS <= hits < len(window)}
    if not flapping:
        return {"id": "flapping", "severity": "ok",
                "title": "No flapping findings",
                "detail": f"No finding appeared in {FLAP_MIN_HITS}+ of the last "
                          f"{len(window)} scans without being persistent."}

    parts = ", ".join(f"{fid} present in {h}/{len(window)} scans"
                      for fid, h in sorted(flapping.items()))
    return {"id": "flapping", "severity": "info",
            "title": f"{len(flapping)} intermittent finding(s)",
            "detail": (f"Intermittent across scans: {parts}. A single scan looks "
                       f"green or red at random; only repeated scans reveal it."),
            "fix": "Investigate on the API side, or accept the flapping if it "
                   "does not affect you.",
            "fixKind": "manual",
            "fixCmd": "python3 scanner.py accept flapping --disk <name> "
                      "--reason '...' --until YYYY-MM-DD",
            "fixImpact": "Marks it accepted. No change to the disk."}


def check_growth_rate(disk: dict, now: datetime,
                      history: list[dict] | None = None) -> dict:
    """Storage growth in bytes/day over the history window."""
    if not history or len(history) < 2:
        return {"id": "growth-rate", "severity": "ok",
                "title": "Growth rate unavailable",
                "detail": f"Needs 2+ scans, have {len(history or [])}."}

    first, last = history[0], history[-1]
    b0 = first.get("activeDataBytes") or 0
    b1 = last.get("activeDataBytes") or 0
    try:
        t0 = datetime.fromisoformat(str(first["scannedAt"]).replace("Z", "+00:00"))
        t1 = datetime.fromisoformat(str(last["scannedAt"]).replace("Z", "+00:00"))
    except (KeyError, ValueError):
        return {"id": "growth-rate", "severity": "ok",
                "title": "Growth rate unavailable",
                "detail": "Timestamps in history are unparseable."}
    days = (t1 - t0).total_seconds() / 86400
    if days <= 0:
        return {"id": "growth-rate", "severity": "ok",
                "title": "Growth rate unavailable",
                "detail": "All scans share a timestamp."}

    bytes_per_day = (b1 - b0) / days
    return {"id": "growth-rate", "severity": "info",
            "title": f"Storage growing {bytes_per_day:,.0f} bytes/day",
            "detail": (f"{b0:,} → {b1:,} bytes over {days:.2f} day(s) across "
                       f"{len(history)} scans. Costs one point at most; it is a "
                       f"trend readout, not a fault.")}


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


HISTORY_CHECKS = (check_metrics_plausibility, check_flapping, check_growth_rate)


def diagnose(disk: dict, now: datetime, history: list[dict] | None = None) -> dict:
    """Run every check. History-aware checks get the per-disk scan history."""
    findings = []
    for check in CHECKS:
        if check in HISTORY_CHECKS:
            findings.append(check(disk, now, history=history))
        else:
            findings.append(check(disk, now))
    weight = {"critical": 10, "warning": 3, "info": 1, "ok": 0}
    score = 100 - sum(weight[f["severity"]] for f in findings)
    return {
        "disk": disk.get("id"),
        "name": disk.get("name"),
        "region": disk.get("region"),
        "score": max(score, 0),
        "findings": findings,
        # fields the history-derived checks need on the next run
        "activeDataBytes": disk.get("activeDataBytes") or 0,
        "metrics_requests": str((disk.get("metrics") or {}).get("requests", "0")),
        "connectedClientCount": disk.get("connectedClientCount") or 0,
        "connectedClientLen": len(disk.get("connectedClients") or []),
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

        acc = r.get("accepted") or []
        if acc:
            print(f"    {C['dim']}{len(acc)} accepted (excluded from score){C['end']}")
            for a in acc:
                print(f"      {C['dim']}· {a['id']}: {a.get('reason')} "
                      f"until {a.get('until')}{C['end']}")
        print()
    total_crit = sum(1 for r in results for f in r["findings"] if f["severity"] == "critical")
    total_warn = sum(1 for r in results for f in r["findings"] if f["severity"] == "warning")
    print(f"  {C['dim']}{'─' * 58}{C['end']}")
    print(f"  {C['bold']}{len(results)} disk(s){C['end']} · "
          f"{C['critical']}{total_crit} critical{C['end']} · "
          f"{C['warning']}{total_warn} warning{C['end']}")
    print()


def load_history(window: int = 20) -> list[dict]:
    """Read the last `window` scan records. Never raises.

    Tolerates corrupt lines, half-written lines, and records from before
    schema_version existed (treated as v0). Returns oldest-first.
    """
    path = STATE_DIR / "scans.jsonl"
    try:
        raw = path.read_text()
    except (OSError, UnicodeDecodeError):
        return []

    records: list[dict] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            # half-written line from a crash, or manual edit
            continue
        if not isinstance(rec, dict):
            continue
        if "scannedAt" not in rec:
            continue
        rec.setdefault("schema_version", 0)  # pre-versioning records
        if not isinstance(rec.get("results"), list):
            rec["results"] = []
        records.append(rec)

    records.sort(key=lambda r: str(r.get("scannedAt", "")))
    if window > 0:
        records = records[-window:]
    return records


def _disk_history(disk_id: str, window: int = 20) -> list[dict]:
    """Per-disk result entries from history, oldest-first."""
    out = []
    for rec in load_history(window):
        for r in rec.get("results", []):
            if r.get("disk") == disk_id:
                out.append({"scannedAt": rec.get("scannedAt"), **r})
    return out


def _new_findings(results: list[dict]) -> list[dict]:
    """Findings present now that were absent in the previous stored scan."""
    records = load_history(window=1)
    if not records:
        return []       # first scan: nothing is "new", avoid a wall of alerts
    before = {}
    for r in records[-1].get("results", []):
        before[r.get("disk")] = {f.get("id") for f in r.get("findings", [])
                                 if f.get("severity") not in (None, "ok")}
    out = []
    for r in results:
        prev_ids = before.get(r.get("disk"), set())
        for f in r.get("findings", []):
            if f.get("severity") in (None, "ok"):
                continue
            if f.get("id") not in prev_ids:
                out.append({"disk": r.get("disk"), "name": r.get("name"),
                            "severity": f.get("severity"),
                            "id": f.get("id"), "title": f.get("title"),
                            "detail": f.get("detail")})
    return out


def _webhook_payload(url: str, new: list[dict]) -> dict:
    """Build a Slack or Discord body depending on the target host."""
    lines = [f"*{n['name']}* — {n['severity'].upper()}: {n['title']}"
             for n in new]
    text = f"Disk Scanner: {len(new)} new finding(s)\n" + "\n".join(lines)
    host = urllib.parse.urlparse(url).hostname or ""
    if "discord" in host:
        return {"content": text}
    return {"text": text}      # Slack and most others


def notify(url: str, new: list[dict]) -> bool:
    """POST new findings. Returns True on success. Never raises."""
    if not new:
        return True
    body = json.dumps(_webhook_payload(url, new)).encode()
    delay = 1.0
    for attempt in range(3):        # initial try + 2 retries
        try:
            req = urllib.request.Request(
                url, data=body, method="POST",
                headers={"Content-Type": "application/json",
                         "User-Agent": "disk-scanner/1.0"})
            with urllib.request.urlopen(req, timeout=10) as r:
                return 200 <= r.status < 300
        except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
            if attempt == 2:
                print(f"  warning: webhook failed after 3 attempts: {e}",
                      file=sys.stderr)
                return False
            time.sleep(delay)
            delay *= 2
    return False


def _chmod_best_effort(path: Path, mode: int = 0o600) -> None:
    """Some filesystems refuse chmod. That must never break a scan."""
    try:
        os.chmod(path, mode)
    except OSError:
        pass


def _rotate(path: Path, keep: int) -> None:
    """Keep the newest `keep` lines. Write to temp then os.replace."""
    if keep <= 0:
        return
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return
    if len(lines) <= keep:
        return
    tmp = path.with_suffix(".rotate.tmp")
    tmp.write_text("\n".join(lines[-keep:]) + "\n")
    os.replace(tmp, path)
    _chmod_best_effort(path)


def save_history(results: list[dict], keep: int = 500) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    path = STATE_DIR / "scans.jsonl"
    line = json.dumps({"schema_version": SCHEMA_VERSION,
                       "scannedAt": stamp,
                       "results": results}) + "\n"

    # Atomic append: one writer at a time via an advisory lock where available.
    try:
        import fcntl
    except ImportError:      # Windows and friends: append without the lock
        with path.open("a") as fh:
            fh.write(line)
    else:
        with path.open("a") as fh:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
                fh.write(line)
                fh.flush()
            finally:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass

    _chmod_best_effort(path)
    _rotate(path, keep)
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
    _chmod_best_effort(path)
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
    records = load_history(window=0)
    if not records:
        print("No scans recorded yet. Run: scanner.py scan")
        return
    print(f"\n  {C['bold']}DISK SCANNER{C['end']}  "
          f"{C['dim']}history · {len(records)} scan(s){C['end']}\n")
    prev: dict[str, int] = {}
    for rec in records[-limit:]:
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

    # derived readouts across the whole window, newest disk set only
    latest = records[-1].get("results") or []
    if latest:
        print(f"  {C['dim']}{'─' * 58}{C['end']}")
        for r in latest:
            hist = _disk_history(r["disk"], FLAP_WINDOW)
            now = datetime.now(timezone.utc)
            growth = check_growth_rate({}, now, history=hist)
            flap = check_flapping({}, now, history=hist)
            print(f"  {C['bold']}{r['name']}{C['end']}")
            if growth["severity"] != "ok":
                print(f"    {C['dim']}growth:{C['end']} {growth['title']}")
            if flap["severity"] != "ok":
                print(f"    {C['info']}flapping:{C['end']} {flap['detail']}")
            elif hist:
                print(f"    {C['dim']}flapping: none ({len(hist)} scans){C['end']}")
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


def _audit_fix(action: str, disk: str, target: str, dry_run: bool,
               result: str, http_status: int | None = None) -> None:
    """Append one record per fix invocation. Never raises."""
    try:
        import getpass
        import socket
        rec = {
            "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "action": action,
            "disk": disk,
            "target": target,
            "dry_run": dry_run,
            "result": result,
            "http": http_status,
            "user": getpass.getuser(),
            "host": socket.gethostname(),
        }
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        path = STATE_DIR / "fixes.jsonl"
        with path.open("a") as fh:
            fh.write(json.dumps(rec) + "\n")
        _chmod_best_effort(path)
    except OSError:
        pass        # audit is best-effort; never fail the fix because of it


def _redact(value: str) -> str:
    """nickname + first 12 chars of an identifier, never the full secret."""
    if not value:
        return ""
    return value[:12] + "…"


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
        label = f"{args.revoke_token} {_redact(ident)}"
        print(f"\n  About to revoke token '{args.revoke_token}' "
              f"({_redact(ident)}) on {target}.")
        print(f"  {C['warning']}Any client still using this token loses access on its "
              f"next mount.{C['end']}")
        if not args.yes:
            print(f"\n  Re-run with {C['bold']}--yes{C['end']} to apply.\n")
            _audit_fix("revoke-token", target, label, True, "dry-run")
            return 0
        status, body = api_delete(
            f"/api/disks/{target}/users/token?identifier={ident}")
        ok = status in (200, 204)
        print(f"  {'✓ revoked' if ok else '✗ failed'} — HTTP {status} {body if not ok else ''}\n")
        _audit_fix("revoke-token", target, label, False,
                   "ok" if ok else "error", status)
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
            _audit_fix("revoke-delegation", target, f"{len(orphans)} delegation(s)",
                       True, "dry-run")
            return 0
        status, body = api_delete(f"/api/disks/{target}/revoke-delegation")
        ok = status in (200, 204)
        print(f"  {'✓ revoked' if ok else '✗ failed'} — HTTP {status} {body if not ok else ''}\n")
        _audit_fix("revoke-delegation", target, f"{len(orphans)} delegation(s)",
                   False, "ok" if ok else "error", status)
        return 0 if ok else 1

    print("Nothing to fix. Use --revoke-token <nickname> or --revoke-delegation.")
    return 1


def show_fixes(limit: int = 20) -> None:
    path = STATE_DIR / "fixes.jsonl"
    try:
        raw = path.read_text()
    except OSError:
        print("\n  No fix history recorded.\n")
        return
    records = []
    for line in raw.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            continue
        if isinstance(rec, dict) and "at" in rec:
            records.append(rec)
    if not records:
        print("\n  No fix history recorded.\n")
        return
    print(f"\n  {C['bold']}FIX HISTORY{C['end']}  "
          f"{C['dim']}{len(records)} invocation(s){C['end']}\n")
    for rec in records[-limit:]:
        dry = rec.get("dry_run")
        col = C["dim"] if dry else (C["ok"] if rec.get("result") == "ok" else C["critical"])
        label = "dry-run" if dry else rec.get("result", "?")
        http = rec.get("http")
        print(f"  {C['dim']}{rec.get('at')}{C['end']}  {col}{label:<8}{C['end']} "
              f"{rec.get('action')}  {C['dim']}{rec.get('target')}{C['end']}"
              + (f"  {C['dim']}HTTP {http}{C['end']}" if http else ""))
        print(f"           {C['dim']}{rec.get('user')}@{rec.get('host')} · "
              f"{rec.get('disk')}{C['end']}")
    print()


SEVERITY_RANK = {"ok": 0, "info": 1, "warning": 2, "critical": 3}


def apply_acceptances(results: list[dict], state_dir: Path) -> None:
    """Move accepted findings out of the scored set onto the result.

    An accepted finding:
      - stops deducting score
      - is ignored by --fail-on and by notifications
      - is still written to history with accepted: true, so the diff stays honest
    Once its expiry passes it counts again and says so.
    """
    import acceptance

    for r in results:
        disk = r.get("disk") or ""
        active = acceptance.active_for(state_dir, disk)
        expired = acceptance.expired_for(state_dir, disk)
        if not active and not expired:
            continue

        kept, accepted_list = [], []
        for f in r.get("findings", []):
            fid = f.get("id")
            if fid in active and f.get("severity") != "ok":
                entry = active[fid]
                accepted_list.append({**f, "accepted": True,
                                      "reason": entry.get("reason"),
                                      "until": entry.get("until")})
                continue
            if fid in expired and f.get("severity") != "ok":
                entry = expired[fid]
                f = {**f, "severity": "info",
                     "detail": (f"{f.get('detail','')} "
                                f"[acceptance expired on {entry.get('until')}]").strip()}
            kept.append(f)

        r["findings"] = kept
        r["accepted"] = accepted_list
        weight = {"critical": 10, "warning": 3, "info": 1, "ok": 0}
        r["score"] = max(0, 100 - sum(weight.get(f.get("severity"), 0)
                                      for f in kept))


def exit_code_for(results: list[dict], fail_on: str) -> int:
    """1 when any finding meets or exceeds the --fail-on threshold."""
    if fail_on == "never":
        return 0
    threshold = SEVERITY_RANK[fail_on]
    for r in results:
        for f in r.get("findings", []):
            if SEVERITY_RANK.get(f.get("severity"), 0) >= threshold:
                return 1
    return 0


def cmd_accept(args) -> int:
    """Manage acceptance records. Writer only; the scan applies them."""
    import acceptance

    if args.list:
        entries = acceptance.list_all(STATE_DIR)
        if not entries:
            print("\n  No acceptances recorded.\n")
            return 0
        print(f"\n  {C['bold']}ACCEPTED FINDINGS{C['end']}\n")
        for e in entries:
            state = ("expired" if e.get("expired") else "active")
            col = C["critical"] if e.get("expired") else C["ok"]
            print(f"  {col}{state:<8}{C['end']} {e.get('check_id')}  "
                  f"{C['dim']}on {e.get('disk')} until {e.get('until')}{C['end']}")
            print(f"           {C['dim']}reason: {e.get('reason')}{C['end']}")
        print()
        return 0

    disk = (args.disk or "").strip()
    if not disk:
        print("--disk is required.", file=sys.stderr)
        return 2

    if args.remove:
        ok, msg = acceptance.remove(STATE_DIR, args.remove, disk)
        print(("  " if ok else "  error: ") + msg)
        return 0 if ok else 1

    check_id = (args.check_id or "").strip()
    if not check_id:
        print("A check id is required, e.g. scanner.py accept flapping "
              "--disk hack --reason '...' --until 2027-01-01", file=sys.stderr)
        return 2
    if not args.reason or not args.until:
        print("--reason and --until are both required to accept a finding.",
              file=sys.stderr)
        return 2

    ok, msg = acceptance.add(STATE_DIR, check_id, disk, args.reason, args.until)
    print(("  " if ok else "  error: ") + msg)
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="scanner.py", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan all disks")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.add_argument("--no-save", action="store_true", help="do not append to history")
    s.add_argument("--fail-on", choices=["critical", "warning", "info", "never"],
                   default="never",
                   help="exit 1 when a finding at this severity or worse is "
                        "present (default: never, always exit 0)")
    s.add_argument("--from-file", metavar="PATH",
                   help="read a disk object from a JSON file, no network calls")
    s.add_argument("--notify-webhook", metavar="URL",
                   help="POST new findings to a Slack or Discord webhook "
                        "(or set SCANNER_WEBHOOK)")
    s.add_argument("--keep", type=int, default=500, metavar="N",
                   help="keep at most N history records (default 500)")
    s.add_argument("--region", choices=sorted(REGIONS),
                   help="which region to scan (default: the built-in GCP one)")
    s.add_argument("--all-regions", action="store_true",
                   help="scan every region in REGIONS; per-region failures do "
                        "not abort the others")
    s.add_argument("--prom", metavar="PATH",
                   help="also write a Prometheus textfile to PATH")
    s.add_argument("--format", choices=["md", "html"],
                   help="write the report as markdown or a static HTML file; "
                        "prints the path")
    h = sub.add_parser("history", help="show previous scans")
    h.add_argument("--limit", type=int, default=8)
    h.add_argument("--fixes", action="store_true",
                   help="show the fix audit log instead of scans")
    a = sub.add_parser("accept", help="suppress a finding with a reason and expiry")
    a.add_argument("check_id", nargs="?", help="finding id, e.g. flapping")
    a.add_argument("--disk", required=False, help="disk name or id")
    a.add_argument("--reason", help="why this is acceptable (required to add)")
    a.add_argument("--until", help="YYYY-MM-DD, at most 180 days out")
    a.add_argument("--list", action="store_true", help="show current acceptances")
    a.add_argument("--remove", metavar="CHECK_ID",
                   help="drop an acceptance for --disk")
    f = sub.add_parser("fix", help="apply a remediation")
    f.add_argument("--disk", help="disk id")
    f.add_argument("--disk-name", help="disk name, resolved via the API")
    f.add_argument("--revoke-token", metavar="NICKNAME")
    f.add_argument("--revoke-delegation", action="store_true")
    f.add_argument("--yes", action="store_true",
                   help="actually apply the change; without this it only dry-runs")
    args = ap.parse_args(argv)

    if args.cmd == "fix":
        return cmd_fix(args)

    if args.cmd == "history":
        if getattr(args, "fixes", False):
            show_fixes(args.limit)
        else:
            show_history(args.limit)
        return 0

    if args.cmd == "accept":
        return cmd_accept(args)

    now = datetime.now(timezone.utc)
    global CURRENT_HOST

    # --- resolve which control planes to hit
    if args.from_file:
        region_hosts = [(None, None)]
    elif args.all_regions:
        region_hosts = [(name, host) for name, host in sorted(REGIONS.items())]
    elif args.region:
        region_hosts = [(args.region, REGIONS[args.region])]
    else:
        region_hosts = [(None, CONTROL_HOST)]

    all_results: list[dict] = []
    region_errors: list[str] = []

    for region_name, host in region_hosts:
        if host:
            CURRENT_HOST = host

        # --- gather disk objects, from the control plane or a local fixture
        if args.from_file:
            try:
                raw = Path(args.from_file).read_text()
                payload = json.loads(raw)
            except OSError as e:
                print(f"Cannot read --from-file: {e}", file=sys.stderr)
                return 2
            except json.JSONDecodeError as e:
                print(f"--from-file is not valid JSON: {e}", file=sys.stderr)
                return 2
            disks = payload.get("data", payload) if isinstance(payload, dict) else payload
            if isinstance(disks, dict):
                disks = [disks]
            if not isinstance(disks, list):
                print("--from-file must contain a disk object or a list of them.",
                      file=sys.stderr)
                return 2
        else:
            try:
                disks = list_disks()
            except SystemExit as e:
                # one region failing must not abort the rest
                region_errors.append(f"{region_name or 'default'}: {e}")
                if not args.all_regions:
                    print(str(e), file=sys.stderr)
                    return 2
                if not args.json:
                    print(f"  {C['critical']}region {region_name} failed: "
                          f"{e}{C['end']}", file=sys.stderr)
                continue

        if not disks:
            if not args.json:
                label = region_name or "default region"
                print(f"  {C['dim']}no disks in {label}{C['end']}")
            continue

        results = []
        for d in disks:
            if args.from_file:
                full = d
            else:
                try:
                    full = disk_detail(d["id"]) if "connectedClients" not in d else d
                except SystemExit as e:
                    region_errors.append(f"{region_name or 'default'}: {e}")
                    if not args.all_regions:
                        print(str(e), file=sys.stderr)
                        return 2
                    continue
            if region_name and not full.get("region"):
                full = {**full, "region": region_name}
            disk_id = full.get("id") or ""
            hist = [] if args.from_file else _disk_history(disk_id, FLAP_WINDOW)
            results.append(diagnose(full, now, history=hist))

        apply_acceptances(results, STATE_DIR)

        if region_name and not args.json:
            print(f"\n  {C['bold']}region {region_name}{C['end']}  "
                  f"{C['dim']}{host}{C['end']}")
        all_results.extend(results)

    results = all_results

    if not results:
        print("No disks found.", file=sys.stderr)
        return 2 if region_errors else exit_code_for([], args.fail_on)

    if args.json:
        payload = {"scannedAt": now.isoformat(), "results": results}
        if region_errors:
            payload["regionErrors"] = region_errors
        print(json.dumps(payload, indent=2))
    else:
        render(results)
        if not args.from_file:
            changes = diff_previous(results)
            if changes:
                print(f"  {C['bold']}since last scan{C['end']}")
                for ch in changes:
                    print(f"    {C['dim']}·{C['end']} {ch}")
                print()
        if region_errors:
            print(f"  {C['critical']}{len(region_errors)} region error(s):{C['end']}")
            for err in region_errors:
                print(f"    {C['dim']}{err}{C['end']}")
            print()

    # --- notify on new findings only, after acceptances so suppressed ones skip
    hook = args.notify_webhook or os.environ.get("SCANNER_WEBHOOK")
    if hook and not args.from_file:
        new_findings = _new_findings(results)
        if new_findings:
            notify(hook, new_findings)
            if not args.json:
                print(f"  {C['dim']}notified {len(new_findings)} new finding(s)"
                      f"{C['end']}\n")

    if args.prom:
        import render_outputs
        try:
            prom_path = render_outputs.prometheus(results, now, Path(args.prom))
        except OSError as e:
            print(f"Cannot write --prom: {e}", file=sys.stderr)
            if not args.json:
                return 2
        else:
            if not args.json:
                print(f"  {C['dim']}prometheus → {prom_path}{C['end']}")

    if args.format:
        import render_outputs
        target = STATE_DIR / ("report.html" if args.format == "html" else "report.md")
        try:
            if args.format == "html":
                out_path = render_outputs.write_html(results, now, target)
            else:
                render_outputs._atomic_write(target, render_outputs.markdown(results, now))
                out_path = target
        except OSError as e:
            print(f"Cannot write --format: {e}", file=sys.stderr)
            if not args.json:
                return 2
        else:
            if not args.json:
                print(f"  {C['dim']}{args.format:<9}→ {out_path}{C['end']}")

    if not args.no_save:
        try:
            path = save_history(results, keep=args.keep)
            report = write_report(results, now)
        except OSError as e:
            print(f"Cannot write scan state: {e}", file=sys.stderr)
            return 2
        if not args.json:
            print(f"  {C['dim']}history  → {path}{C['end']}")
            print(f"  {C['dim']}report   → {report}{C['end']}\n")

    if region_errors:
        # a failed region is an operational error even if the rest succeeded
        return 2
    return exit_code_for(results, args.fail_on)


if __name__ == "__main__":
    sys.exit(main())
