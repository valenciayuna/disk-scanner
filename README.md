<div align="center">

# Disk Scanner

**Health diagnostics for Archil disks — with the scan history written to the disk it is auditing.**

`10 checks` · `0–100 score` · `actionable fixes` · `zero dependencies`

Built for the [Archil Holiday Hackathon](https://archil.com/holiday-hackathon) · `#ArchilHolidayHack`

<video src="https://github.com/valenciayuna/disk-scanner/raw/master/docs/demo.mp4" controls muted playsinline width="100%"></video>

*104-second demo — the scan, the three findings, and the fix workflow.*

[![Disk Scanner running against a live Archil disk](docs/scan.png)](docs/demo.mp4)

</div>

---

## The gap it fills

Everyone in this hackathon built an agent that **uses** an Archil disk.

Nobody built one that **audits** it.

Archil gives you a control plane and a filesystem. What it does not give you is
a health view: which mount tokens are still alive, which are over-privileged,
whether the client count means anything, whether the metrics are real. You find
out when something breaks.

Disk Scanner reads the control plane, runs ten checks against the live disk
object, scores it out of 100, tells you how to fix what it found — and keeps
every scan on the disk itself, so drift between runs becomes visible.

## What it looks like

```
  DISK SCANNER  Archil health diagnostics
  scanned 2026-12-15 05:11:47 UTC · 1 disk(s)

  hack  dsk-0000000000024612 · gcp-us-central1
   91/100  ███░███░███░

    WARNING  Client count disagrees with client list
             connectedClientCount=1 but connectedClients has 0 entries.
             fix: Read connectedClients, not connectedClientCount.  [client-side]

    WARNING  All 2 mount tokens are read-write
             None of hack-default, agent-storage is readOnly. A token minted
             for a read-only consumer can still delete data.
             fix: Revoke tokens you cannot account for, then mint scoped ones.  [manual]
               $ python3 scanner.py fix --revoke-token <nickname> --disk dsk-...
               impact: Deletes a credential. Any client still using it loses access.

    WARNING  Metrics report no requests on an active disk
             metrics.requests=0 while activeDataBytes=8284260 and
             connectedClientCount=1.
             fix: Poll metrics on an interval and store the series yourself.  [client-side]

    7 check(s) passed
  ──────────────────────────────────────────────────────────
  1 disk(s) · 0 critical · 3 warning

  since last scan
    · hack: score 97 → 91 (-6)
    · hack: new issue metrics-implausible
    · hack: new issue write-tokens
```

That is a real run against a real disk. The three warnings were not staged.

## Why the history lives on the disk

This is the part that makes it an Archil project rather than a script that
happens to call an Archil API.

```
┌──────────────────┐        read        ┌─────────────────────┐
│  Archil control  │ ◄───────────────── │                     │
│      plane       │                    │    Disk Scanner     │
└──────────────────┘                    │                     │
                                        └──────────┬──────────┘
                                                   │ write
                                                   ▼
                                        ┌─────────────────────┐
                                        │  /mnt/archil/memory │
                                        │   scans.jsonl       │
                                        │   latest-report.md  │
                                        └─────────────────────┘
```

Scan history is appended to `scans.jsonl` on the mounted disk. That single
choice unlocks the most useful output the tool has:

**The diff.** `connectedClientCount` disagreed with `connectedClients` on one
call and agreed on the next. A one-shot check would have shown you nothing.
Because the previous scan survives on the disk, the next run says *"score 97 →
91, new issue: metrics-implausible"* — and an intermittent problem becomes
visible.

Without the disk there is no history. Without history, half these checks are
theatre.

## The ten checks

| Check | Catches | Why it matters |
| --- | --- | --- |
| `health` | Disk or filesystem handler not `available` | Something is already broken |
| `orphaned-delegations` | Delegation outliving its process | Holds a write lock, blocks the next mount |
| `client-count-mismatch` | `connectedClientCount` ≠ `connectedClients` | Any monitor picks the wrong number |
| `mount-vs-clients` | Mount `connected`, nothing attached | Phantom liveness |
| `stale-tokens` | Active tokens older than 30 days | Standing credentials nobody rotates |
| `write-tokens` | Every token read-write, none scoped | One leak = the whole disk |
| `metrics-implausible` | Zero requests on a busy disk | Cost and load dashboards lie |
| `client-fields-blank` | Client records with empty `name`/`status` | Grouping and alerting break |
| `zero-usage` | Storage provisioned, never written | Paying for nothing |
| `never-mounted` | `available` disk with no mount history | Created and forgotten |

**Scoring:** starts at 100, deducts 10 per critical, 3 per warning, 1 per info.

## Every finding ships with a fix

Each finding carries a remediation tagged by who has to act:

| Kind | Meaning |
| --- | --- |
| `client-side` | Your code reads the wrong field. Nothing to change on the disk. |
| `manual` | Needs a human call. The tool prints the exact command and its impact. |
| `auto` | Safe to apply unthinkingly. |

### `fix` dry-runs by default

This is the part that matters for safety. Nothing changes until you add `--yes`:

```sh
# what would happen — changes nothing
python3 scanner.py fix --disk-name hack --revoke-token old-dashboard

# now actually do it
python3 scanner.py fix --disk-name hack --revoke-token old-dashboard --yes
```

The dry run tells you what it is about to break:

```
  About to revoke token 'agent-storage' (7762ff5ed122…) on dsk-0000000000024612.
  Any client still using this token loses access on its next mount.

  Re-run with --yes to apply.
```

| Flag | Effect |
| --- | --- |
| `--revoke-token <nickname>` | Delete an active mount token |
| `--revoke-delegation` | Release an orphaned write lock |

**What it refuses to do:** mint tokens, flip `readOnly`, or resize a disk. Those
need intent the scanner cannot infer from the object it reads. A tool that
guesses at destructive changes is worse than no tool.

## Get running in four commands

```sh
# 1. mount your disk
archil mount dsk-0000000000024612 /mnt/archil --region gcp-us-central1

# 2. point at your key
export ARCHIL_API_KEY=key-...

# 3. scan
python3 scanner.py scan

# 4. what changed since last time?
python3 scanner.py history
```

No `pip install`. No `npm install`. Python 3.10+ and the standard library.

> **Gotcha worth an afternoon:** the key goes in the `Authorization` header
> **as-is, with no `Bearer` prefix**. The official SDK adds `Bearer` and the
> control plane answers `401` — which reads exactly like a revoked key. It is
> commented in the source so nobody else loses that time.

### Subcommands

```sh
python3 scanner.py scan            # coloured report, appends to history
python3 scanner.py scan --json     # machine-readable, for a dashboard
python3 scanner.py scan --no-save  # look without recording
python3 scanner.py history         # score per disk per scan, with deltas
python3 scanner.py fix ... --yes   # remediate
```

### Another disk, another region

```sh
export SCANNER_STATE=/mnt/yourdisk/memory/disk-scanner
```

`CONTROL_HOST` in `scanner.py` selects the control plane — `gcp-us-central1` is
`control.blue.*`, AWS regions are `control.green.*`.

## The three findings that are not hypothetical

Every warning in the screenshot above came from the first scan of the disk this
was built on:

1. **Three active mount tokens, all `readOnly: false`.** Including the one minted
   for a read-only consumer. Archil lets you cut a narrow credential, and nothing
   nudges you to.
2. **`metrics.requests` read `0` while `activeDataBytes` was 36 KB and climbing**
   with a client actively writing. Any dashboard built on that field under-reports
   by everything.
3. **`connectedClientCount` and `connectedClients` disagreed**, then agreed on
   the next call. Intermittent — which is precisely why the diff exists.

## Layout

```
scanner.py        the whole tool — stdlib only
demo_token.py     creates and revokes a mount token, for exercising the checks
```

`demo_token.py --clean` revokes whatever it created.

## Limits, stated plainly

- **No historical metrics.** Archil exposes only the current value, so
  `metrics-implausible` fires on the *shape* of the numbers, not a time series.
- **One region per run.** `CONTROL_HOST` is a constant.
- **It does not fix without `--yes`.** A diagnostic that can silently mutate what
  it is diagnosing is not safe in a cron job.
- **It does not watch.** Run it from cron, a CI step, or by hand — it reports and
  exits.

---

<div align="center">

Built with [Archil](https://archil.com) disks · `#ArchilHolidayHack` · [@archildata](https://x.com/archildata)

</div>
