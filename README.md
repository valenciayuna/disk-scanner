# Disk Scanner

Health diagnostics for [Archil](https://archil.com) disks, with scan history
kept on the disk it is inspecting.

Every other agent in the holiday hackathon *uses* an Archil disk. Disk Scanner
*audits* one. It reads the Archil control plane, runs ten checks against the
live disk object, scores the result out of 100, and appends each scan to a
JSONL history on the disk itself — so you can see what changed between runs.

```
  hack  dsk-0000000000024612 · gcp-us-central1
   91/100  ███░███░███░

    WARNING  All 3 mount tokens are read-write
             None of hack-default, agent-storage, demo-stale-token is readOnly.
             A token minted for a read-only consumer can still delete data, so
             the blast radius of a leaked token is the whole disk.
    WARNING  Metrics report no requests on an active disk
             metrics.requests=0 while activeDataBytes=36959 and
             connectedClientCount=1.
    7 check(s) passed

  since last scan
    · hack: score 97 → 91 (-6)
    · hack: new issue metrics-implausible
    · hack: new issue write-tokens
```

## What it checks

| Check | What it catches |
| --- | --- |
| `health` | Disk or filesystem handler not `available` |
| `orphaned-delegations` | A delegation outliving its process, holding a write lock |
| `client-count-mismatch` | `connectedClientCount` disagreeing with `connectedClients` |
| `mount-vs-clients` | A mount reported `connected` with nothing attached |
| `stale-tokens` | Active mount tokens older than 30 days |
| `write-tokens` | Every mount token read-write, none scoped read-only |
| `metrics-implausible` | Zero requests reported on a disk with data and clients |
| `client-fields-blank` | Client records with empty `name` or `status` |
| `zero-usage` | Provisioned storage never written to |
| `never-mounted` | `available` disk with `lastMountedAt` null |

Scoring starts at 100 and deducts 10 per critical, 3 per warning, 1 per info.

## Every finding ships with a fix

Each finding carries a remediation, tagged by who has to act:

| Kind | Meaning |
| --- | --- |
| `client-side` | Your code is reading the wrong field. Nothing to change on the disk. |
| `manual` | Needs a human decision. The tool prints the exact command. |
| `auto` | Safe to apply without thinking about it. |

The scan output shows the fix inline:

```
WARNING  All 2 mount tokens are read-write
         fix: Revoke tokens you cannot account for, then mint scoped ones.  [manual]
           $ python3 scanner.py fix --revoke-token <nickname> --disk dsk-...
           impact: Deletes a credential. Any client still using it loses access.
```

### Applying a fix

`fix` **dry-runs by default.** It prints what it would do and stops. Nothing is
changed until you add `--yes`:

```sh
# see what would happen
python3 scanner.py fix --disk-name hack --revoke-token old-dashboard

# actually do it
python3 scanner.py fix --disk-name hack --revoke-token old-dashboard --yes
```

Every action prints its impact before it runs. Revoking a token that a live
client still uses breaks that client on its next mount, so the confirmation line
says so rather than burying it.

Available actions:

| Flag | Effect |
| --- | --- |
| `--revoke-token <nickname>` | Delete an active mount token |
| `--revoke-delegation` | Release an orphaned write lock |

What it deliberately will not do: mint tokens, change `readOnly`, or resize
anything. Those need intent the scanner cannot infer.

## Why these checks

They are not hypothetical. Every one of the three warnings above was found on a
real disk while building this, on the first scan:

- The disk had three active mount tokens. All three were `readOnly: false`,
  including the one created for a read-only consumer. Archil lets you cut a
  narrow credential and nothing nudges you to.
- `metrics.requests` read `0` while `activeDataBytes` was ~36 KB and a client was
  connected and actively writing. Any dashboard built on that field under-reports.
- `connectedClientCount` and `connectedClients` disagreed on one call and agreed
  on the next, so the mismatch is intermittent — which is exactly the kind of
  thing you only catch by scanning repeatedly and diffing.

## How it uses Archil

Two ways, both load-bearing:

1. **It reads the Archil control plane** at
   `control.blue.us-central1.gcp.prod.archil.com` to get the disk object.
2. **It stores its own state on an Archil disk.** Scan history
   (`scans.jsonl`) and the latest report (`latest-report.md`) are written under
   `$SCANNER_STATE`, which defaults to `/mnt/archil/memory/disk-scanner` — a
   directory on an Archil disk mounted at `/mnt/archil`. The diff-since-last-scan
   feature only exists because that history survives across runs on the disk.

## Run it

Requirements: Python 3.10+, an Archil API key, a mounted disk.

```sh
# 1. Mount your disk
archil mount dsk-0000000000024612 /mnt/archil --region gcp-us-central1

# 2. Point at your key
export ARCHIL_API_KEY=key-...

# 3. Scan
python3 scanner.py scan

# 4. See what changed over time
python3 scanner.py history
```

The key goes in the `Authorization` header **as-is, with no `Bearer` prefix**.
The SDK adds `Bearer` and the control plane rejects it — that cost an afternoon
to find, so it is commented in the code.

### Output modes

```sh
python3 scanner.py scan            # coloured table, appends to history
python3 scanner.py scan --json     # machine-readable, for a dashboard
python3 scanner.py scan --no-save  # do not append a history record
python3 scanner.py history         # score per disk per scan, with deltas
```

### Different disk

```sh
export SCANNER_STATE=/mnt/yourdisk/memory/disk-scanner
```

The control-plane host is a constant in `scanner.py`; change `CONTROL_HOST` for
another region (`gcp-us-central1` is `control.blue.*`, AWS regions are
`control.green.*`).

## Files

```
scanner.py          the whole tool, no dependencies beyond stdlib
demo_token.py      creates and revokes a mount token, for testing the checks
```

`scanner.py` subcommands:

```sh
python3 scanner.py scan [--json] [--no-save]     # diagnose
python3 scanner.py history [--limit N]           # score over time
python3 scanner.py fix ... [--yes]               # remediate
```

`demo_token.py --clean` revokes what it created.

## What it does not do

It does not fix anything without `--yes`. The `fix` subcommand dry-runs by
default and prints the impact of the change before applying it. A diagnostic
that can silently mutate the thing it is diagnosing is not safe to run in a
cron job.

It also does not poll the metrics endpoint historically — Archil exposes only
the current value — so `metrics-implausible` fires on the shape of the numbers
rather than on a time series.
