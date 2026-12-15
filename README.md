<div align="center">

# Disk Scanner

**Health diagnostics for Archil disks — with the scan history written to the disk it is auditing.**

`12 checks` · `0–100 score` · `actionable fixes` · `stdlib only`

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

Disk Scanner reads the control plane, runs twelve checks against the live disk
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

## The twelve checks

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
| `flapping` | A finding in 3+ of the last 10 scans, but not all | Intermittent problems are invisible in one scan |
| `growth-rate` | Storage growth in bytes/day | Cost trend, not a fault — costs at most 1 point |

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
python3 scanner.py scan                    # report, appends to history
python3 scanner.py scan --json             # machine-readable
python3 scanner.py scan --no-save          # look without recording
python3 scanner.py scan --from-file d.json # offline, no network calls
python3 scanner.py scan --fail-on warning  # exit 1 when something is wrong
python3 scanner.py scan --keep 500         # trim history after writing
python3 scanner.py scan --notify-webhook URL
python3 scanner.py scan --region aws-us-east-1
python3 scanner.py scan --all-regions
python3 scanner.py scan --prom /var/lib/node/metrics/disk.prom
python3 scanner.py scan --format html      # static file, no JavaScript
python3 scanner.py history                 # score per disk per scan, with deltas
python3 scanner.py history --fixes         # what fix has actually done
python3 scanner.py accept flapping --disk hack \
    --reason "known API quirk" --until 2027-01-15
python3 scanner.py accept --list
python3 scanner.py accept --remove flapping --disk hack
python3 scanner.py fix ... --yes           # remediate
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | below the `--fail-on` threshold (the default, `never`, always exits 0) |
| 1 | a finding at or above the threshold is present |
| 2 | operational error — control plane unreachable, 401, bad `--from-file`, state dir unwritable, or any region failed under `--all-regions` |

`--json` still prints valid JSON on stdout at any exit code.

### Accepting a finding

A finding you have decided to live with can be suppressed, but never silently:

```sh
python3 scanner.py accept client-count-mismatch --disk hack \
  --reason "API returns a stale scalar; the array is authoritative" \
  --until 2027-01-15
```

`--reason` and `--until` are both mandatory, and `--until` may not be more than
180 days out. Accepted findings drop out of the score, out of `--fail-on`, and
out of notifications, but stay in history with `accepted: true` so the diff
stays honest. When the date passes, the finding counts again and the report
says `acceptance expired on <date>`.

### Notifications

`--notify-webhook URL` (or `SCANNER_WEBHOOK`) POSTs **only findings that were not
present in the previous scan**. Nothing new, nothing sent. Slack (`{"text":...}`)
and Discord (`{"content":...}`) are picked by hostname; anything else gets the
Slack shape. A webhook failure logs a warning and never changes the exit code,
and the URL is never written to history or reports.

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
scanner.py           CLI, checks, history, rendering
acceptance.py        accept/suppress records with reason and expiry
render_outputs.py    Prometheus textfile and static HTML
demo_token.py        creates and revokes a mount token, for testing the checks
tests/               unittest suite + one fixture per check
```

### Tests

```sh
python3 -m unittest discover -s tests
```

65 tests, stdlib `unittest` only. They cover every check, the 10/3/1 scoring,
the scan diff, the tolerant history reader, exit codes, acceptance expiry,
rotation, webhook payload selection, the fix audit log, and that `fix` without
`--yes` never reaches the mutating HTTP call (mocked and asserted). One test
plants a token secret in a fixture disk and asserts it appears in neither
`scans.jsonl` nor `latest-report.md`.

`demo_token.py --clean` revokes whatever it created.

## Limits, stated plainly

**History-derived trends need history.** `flapping`, the stuck-counter upgrade,
and the growth readout all read `scans.jsonl`. On a fresh disk they have
nothing to compare against:

| Feature | Needs |
| --- | --- |
| growth rate | 2+ scans |
| flapping detection | 3+ scans, and 3 hits in the last 10 |
| "counter is stuck" upgrade | 10 consecutive zero-request scans with rising data |

Below those thresholds each one says so in its own output rather than guessing.
A single scan can tell you a disk is unhealthy; it cannot tell you a finding is
intermittent.

- **One region per run unless you ask.** `--region` picks one, `--all-regions`
  loops all four, otherwise the built-in GCP host is used. The region list is
  copied from what the official SDK ships — four hosts, not two.
- **No live metrics series.** Archil exposes the current value only. The stuck
  counter is inferred from your own stored scans, which means it is as good as
  how often you run this.
- **It does not fix without `--yes`.** Dry run by default, impact printed first.
- **It does not watch.** Run it from cron or CI; it reports and exits.

### Cron

```sh
# every 15 minutes, alert only on new findings, fail the job on critical
*/15 * * * * cd /opt/disk-scanner && \
  SCANNER_STATE=/mnt/archil/memory/disk-scanner \
  ARCHIL_API_KEY=... SCANNER_WEBHOOK=https://hooks.slack.com/... \
  python3 scanner.py scan --fail-on critical --keep 500 >> /var/log/disk-scanner.log 2>&1
```

### CI

```yaml
- name: Disk Scanner
  env:
    ARCHIL_API_KEY: ${{ secrets.ARCHIL_API_KEY }}
    SCANNER_STATE: /tmp/disk-scanner
  run: python3 scanner.py scan --fail-on warning --no-save
  # exit 1 fails the job, exit 2 means the scanner itself broke
```

---

<div align="center">

Built with [Archil](https://archil.com) disks · `#ArchilHolidayHack` · [@archildata](https://x.com/archildata)

</div>
