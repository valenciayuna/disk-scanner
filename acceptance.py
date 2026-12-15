"""Acceptance records: suppress a finding with a reason and an expiry."""
from __future__ import annotations

import json
import os
import sys
from datetime import date, datetime, timezone
from pathlib import Path

MAX_DAYS_AHEAD = 180


def _path(state_dir: Path) -> Path:
    return state_dir / "accepted.json"


def load_accepted(state_dir: Path) -> dict:
    """Read accepted.json. Never raises; returns {} on any problem."""
    p = _path(state_dir)
    try:
        data = json.loads(p.read_text())
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _save(state_dir: Path, data: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    p = _path(state_dir)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True))
    os.replace(tmp, p)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass        # some filesystems refuse chmod; never crash on it


def key_for(check_id: str, disk: str) -> str:
    return f"{disk}::{check_id}"


def add(state_dir: Path, check_id: str, disk: str, reason: str,
        until: str) -> tuple[bool, str]:
    reason = (reason or "").strip()
    if not reason:
        return False, "--reason is required and must not be empty."
    try:
        expiry = date.fromisoformat(until)
    except (TypeError, ValueError):
        return False, f"--until must be YYYY-MM-DD, got {until!r}."

    today = datetime.now(timezone.utc).date()
    if expiry < today:
        return False, f"--until {until} is in the past."
    if (expiry - today).days > MAX_DAYS_AHEAD:
        return False, (f"--until {until} is more than {MAX_DAYS_AHEAD} days "
                       f"away. Acceptances are meant to be temporary.")

    data = load_accepted(state_dir)
    data[key_for(check_id, disk)] = {
        "check_id": check_id,
        "disk": disk,
        "reason": reason,
        "until": expiry.isoformat(),
        "acceptedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    _save(state_dir, data)
    return True, f"Accepted {check_id} on {disk} until {expiry.isoformat()}."


def remove(state_dir: Path, check_id: str, disk: str) -> tuple[bool, str]:
    data = load_accepted(state_dir)
    k = key_for(check_id, disk)
    if k not in data:
        return False, f"{check_id} is not accepted on {disk}."
    del data[k]
    _save(state_dir, data)
    return True, f"Removed the acceptance for {check_id} on {disk}."


def list_all(state_dir: Path) -> list[dict]:
    out = []
    today = datetime.now(timezone.utc).date()
    for entry in load_accepted(state_dir).values():
        try:
            expiry = date.fromisoformat(entry.get("until", ""))
        except ValueError:
            expiry = None
        out.append({**entry,
                    "expired": bool(expiry and expiry < today)})
    out.sort(key=lambda e: (e.get("disk", ""), e.get("check_id", "")))
    return out


def active_for(state_dir: Path, disk: str) -> dict[str, dict]:
    """check_id -> acceptance entry, for entries that have not expired."""
    today = datetime.now(timezone.utc).date()
    out = {}
    for entry in load_accepted(state_dir).values():
        if entry.get("disk") != disk:
            continue
        try:
            expiry = date.fromisoformat(entry.get("until", ""))
        except ValueError:
            continue
        if expiry >= today:
            out[entry["check_id"]] = entry
    return out


def expired_for(state_dir: Path, disk: str) -> dict[str, dict]:
    today = datetime.now(timezone.utc).date()
    out = {}
    for entry in load_accepted(state_dir).values():
        if entry.get("disk") != disk:
            continue
        try:
            expiry = date.fromisoformat(entry.get("until", ""))
        except ValueError:
            continue
        if expiry < today:
            out[entry["check_id"]] = entry
    return out
