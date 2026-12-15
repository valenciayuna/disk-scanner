"""Tests for Disk Scanner. Run: python3 -m unittest discover -s tests"""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import scanner  # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)


def load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def run_scan(*argv: str) -> tuple[int, str]:
    """Run main() with stdout captured."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = scanner.main(list(argv))
    return code, buf.getvalue()


class StateDirMixin(unittest.TestCase):
    """Each test gets its own SCANNER_STATE so nothing touches a real disk."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig_state = scanner.STATE_DIR
        scanner.STATE_DIR = Path(self._tmp.name)

    def tearDown(self):
        scanner.STATE_DIR = self._orig_state
        self._tmp.cleanup()


# ------------------------------------------------------------------ checks

class TestChecks(unittest.TestCase):
    def test_healthy_disk_has_no_problems(self):
        result = scanner.diagnose(load("healthy.json"), NOW)
        bad = [f for f in result["findings"] if f["severity"] != "ok"]
        self.assertEqual(bad, [], f"healthy fixture produced {bad}")

    def test_health_bad(self):
        r = scanner.check_health_status(load("health_bad.json"), NOW)
        self.assertEqual(r["severity"], "critical")

    def test_health_ok(self):
        r = scanner.check_health_status(load("healthy.json"), NOW)
        self.assertEqual(r["severity"], "ok")

    def test_orphaned_delegations(self):
        r = scanner.check_orphaned_delegations(load("delegation_bad.json"), NOW)
        self.assertEqual(r["severity"], "critical")
        self.assertEqual(r["id"], "orphaned-delegations")

    def test_client_count_mismatch(self):
        r = scanner.check_client_mismatch(load("client_mismatch.json"), NOW)
        self.assertEqual(r["id"], "client-count-mismatch")
        self.assertEqual(r["severity"], "warning")

    def test_client_count_ok(self):
        r = scanner.check_client_mismatch(load("healthy.json"), NOW)
        self.assertEqual(r["severity"], "ok")

    def test_mount_without_client(self):
        r = scanner.check_mount_vs_clients(load("mount_no_client.json"), NOW)
        self.assertEqual(r["severity"], "warning")
        # the id must be stable so flapping detection can track it
        self.assertEqual(r["id"], "mount-vs-clients")

    def test_stale_token(self):
        r = scanner.check_stale_tokens(load("stale_token.json"), NOW)
        self.assertEqual(r["severity"], "warning")
        self.assertEqual(r["id"], "stale-tokens")

    def test_no_stale_token(self):
        r = scanner.check_stale_tokens(load("healthy.json"), NOW)
        self.assertEqual(r["severity"], "ok")

    def test_all_write_tokens(self):
        r = scanner.check_write_tokens(load("write_tokens.json"), NOW)
        self.assertEqual(r["severity"], "warning")
        self.assertIn("read-write", r["title"])

    def test_metrics_zero_shape_only(self):
        """Without history it falls back to the shape-based warning."""
        r = scanner.check_metrics_plausibility(load("metrics_zero.json"), NOW, history=[])
        self.assertEqual(r["severity"], "warning")
        self.assertIn("too short", r["detail"])

    def test_client_fields_blank(self):
        r = scanner.check_client_fields(load("client_blank.json"), NOW)
        self.assertEqual(r["severity"], "info")

    def test_zero_usage(self):
        r = scanner.check_zero_usage(load("zero_usage.json"), NOW)
        self.assertEqual(r["severity"], "info")
        self.assertEqual(r["id"], "zero-usage")

    def test_never_mounted(self):
        r = scanner.check_never_mounted(load("never_mounted.json"), NOW)
        self.assertEqual(r["severity"], "info")


class TestGrowthAndFlapping(unittest.TestCase):
    def _hist(self, sizes, reqs=None):
        reqs = reqs or ["0"] * len(sizes)
        out = []
        for i, (sz, rq) in enumerate(zip(sizes, reqs)):
            out.append({"scannedAt": f"2026-12-{i+1:02d}T00:00:00Z",
                        "activeDataBytes": sz, "metrics_requests": rq,
                        "findings": []})
        return out

    def test_growth_rate_computed(self):
        hist = self._hist([1000, 2000, 3000])
        r = scanner.check_growth_rate({}, NOW, history=hist)
        self.assertEqual(r["severity"], "info")
        self.assertIn("bytes/day", r["title"])

    def test_growth_needs_two_scans(self):
        r = scanner.check_growth_rate({}, NOW, history=self._hist([1000]))
        self.assertEqual(r["severity"], "ok")

    def test_stuck_counter_after_streak(self):
        n = scanner.ZERO_REQUEST_STREAK
        hist = self._hist([100 * (i + 1) for i in range(n + 2)])
        disk = {"metrics": {"requests": "0"}, "activeDataBytes": 100 * (n + 3),
                "connectedClientCount": 1}
        r = scanner.check_metrics_plausibility(disk, NOW, history=hist)
        self.assertEqual(r["severity"], "warning")
        self.assertIn("stuck", r["title"])

    def test_flapping_detected(self):
        hist = []
        # client-count-mismatch appears in 4 of 10 scans, not all
        for i in range(10):
            findings = []
            if i < 4:
                findings.append({"id": "client-count-mismatch",
                                 "severity": "warning"})
            hist.append({"scannedAt": f"2026-12-{i+1:02d}T00:00:00Z",
                         "findings": findings})
        r = scanner.check_flapping({}, NOW, history=hist)
        self.assertEqual(r["severity"], "info")
        self.assertIn("client-count-mismatch", r["detail"])
        self.assertIn("4/10", r["detail"])

    def test_persistent_finding_is_not_flapping(self):
        hist = [{"scannedAt": f"2026-12-{i+1:02d}T00:00:00Z",
                 "findings": [{"id": "stale-tokens", "severity": "warning"}]}
                for i in range(5)]
        r = scanner.check_flapping({}, NOW, history=hist)
        self.assertEqual(r["severity"], "ok")


# ------------------------------------------------------------------ scoring

class TestScoring(unittest.TestCase):
    def test_weights_are_ten_three_one(self):
        disk = load("healthy.json")
        base = scanner.diagnose(disk, NOW, history=[])
        self.assertEqual(base["score"], 100)

        d = json.loads(json.dumps(disk))
        d["orphanedDelegations"] = [{"id": "x"}]
        self.assertEqual(scanner.diagnose(d, NOW, history=[])["score"], 90)

        d = json.loads(json.dumps(disk))
        d["connectedClientCount"] = 9   # warning
        self.assertEqual(scanner.diagnose(d, NOW, history=[])["score"], 97)

        d = json.loads(json.dumps(disk))
        d["lastMountedAt"] = None       # info
        self.assertEqual(scanner.diagnose(d, NOW, history=[])["score"], 99)

    def test_score_never_negative(self):
        d = load("healthy.json")
        d["status"] = "down"
        d["fsHandlerStatus"] = "down"
        d["orphanedDelegations"] = [{"id": "a"}, {"id": "b"}]
        d["connectedClientCount"] = 99
        d["lastMountedAt"] = None
        d["activeDataBytes"] = 0
        d["monthlyUsage"] = "$0.00"
        self.assertGreaterEqual(scanner.diagnose(d, NOW, history=[])["score"], 0)


# ------------------------------------------------------------------ history

class TestHistoryReader(StateDirMixin):
    def test_tolerates_corrupt_and_partial_lines(self):
        path = scanner.STATE_DIR / "scans.jsonl"
        path.write_text(
            '{"scannedAt":"2026-12-01T00:00:00Z","results":[]}\n'
            'not json at all\n'
            '{"scannedAt":"2026-12-02T00:00:00Z","resu\n'   # half-written
            '{"scannedAt":"2026-12-03T00:00:00Z","results":[],"schema_version":1}\n'
            '\n'
        )
        recs = scanner.load_history(window=0)
        self.assertEqual(len(recs), 2)
        self.assertEqual(recs[0]["schema_version"], 0)      # v0 backfill
        self.assertEqual(recs[1]["schema_version"], 1)

    def test_missing_file_returns_empty(self):
        self.assertEqual(scanner.load_history(), [])

    def test_window_keeps_newest(self):
        path = scanner.STATE_DIR / "scans.jsonl"
        lines = [json.dumps({"scannedAt": f"2026-12-{i:02d}T00:00:00Z",
                             "results": []}) for i in range(1, 11)]
        path.write_text("\n".join(lines) + "\n")
        recs = scanner.load_history(window=3)
        self.assertEqual(len(recs), 3)
        self.assertEqual(recs[-1]["scannedAt"], "2026-12-10T00:00:00Z")


class TestDiff(StateDirMixin):
    def test_diff_reports_new_and_resolved(self):
        scanner.save_history([
            {"disk": "dsk-1", "name": "a", "region": "r", "score": 90,
             "findings": [{"id": "stale-tokens", "severity": "warning"}]},
        ])
        current = [{"disk": "dsk-1", "name": "a", "region": "r", "score": 97,
                    "findings": [{"id": "client-count-mismatch",
                                  "severity": "warning"}]}]
        changes = scanner.diff_previous(current)
        joined = " | ".join(changes)
        self.assertIn("90 → 97", joined)
        self.assertIn("resolved stale-tokens", joined)
        self.assertIn("new issue client-count-mismatch", joined)


# ------------------------------------------------------------------ exit codes

class TestExitCodes(StateDirMixin):
    def _write(self, name, disk):
        p = scanner.STATE_DIR / name
        p.write_text(json.dumps(disk))
        return str(p)

    def test_default_is_zero(self):
        f = self._write("bad.json", load("health_bad.json"))
        code, _ = run_scan("scan", "--from-file", f, "--no-save")
        self.assertEqual(code, 0)

    def test_fail_on_critical(self):
        f = self._write("bad.json", load("health_bad.json"))
        code, _ = run_scan("scan", "--from-file", f, "--no-save",
                           "--fail-on", "critical")
        self.assertEqual(code, 1)

    def test_fail_on_warning_when_only_warning(self):
        f = self._write("w.json", load("client_mismatch.json"))
        code, _ = run_scan("scan", "--from-file", f, "--no-save",
                           "--fail-on", "critical")
        self.assertEqual(code, 0)
        code, _ = run_scan("scan", "--from-file", f, "--no-save",
                           "--fail-on", "warning")
        self.assertEqual(code, 1)

    def test_fail_on_with_json_keeps_valid_json(self):
        f = self._write("w.json", load("client_mismatch.json"))
        code, out = run_scan("scan", "--from-file", f, "--no-save",
                             "--json", "--fail-on", "warning")
        self.assertEqual(code, 1)
        json.loads(out)  # must not raise

    def test_operational_error_is_two(self):
        code, _ = run_scan("scan", "--from-file", "/nonexistent/file.json")
        self.assertEqual(code, 2)


class TestFromFile(StateDirMixin):
    def test_no_network_calls(self):
        f = scanner.STATE_DIR / "disk.json"
        f.write_text(json.dumps(load("healthy.json")))
        with mock.patch.object(scanner, "list_disks") as ld, \
             mock.patch.object(scanner, "disk_detail") as dd:
            run_scan("scan", "--from-file", str(f), "--no-save")
        ld.assert_not_called()
        dd.assert_not_called()

    def test_accepts_data_wrapper(self):
        f = scanner.STATE_DIR / "disk.json"
        f.write_text(json.dumps({"data": [load("healthy.json")]}))
        code, out = run_scan("scan", "--from-file", str(f), "--no-save", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(out)["results"]), 1)


# ------------------------------------------------------------------ fix safety

class TestFixSafety(StateDirMixin):
    def test_dry_run_never_mutates(self):
        with mock.patch.object(scanner, "api_delete") as dele, \
             mock.patch.object(scanner, "disk_detail") as detail, \
             mock.patch.object(scanner, "list_disks") as ld:
            detail.return_value = load("healthy.json")
            ld.return_value = [load("healthy.json")]
            code = scanner.cmd_fix(type("A", (), {
                "disk": "dsk-0000000000000001", "disk_name": None,
                "revoke_token": "healthy-token", "revoke_delegation": False,
                "yes": False,
            })())
        self.assertEqual(code, 0)
        dele.assert_not_called()

    def test_dry_run_delegation_never_mutates(self):
        bad = load("delegation_bad.json")
        with mock.patch.object(scanner, "api_delete") as dele, \
             mock.patch.object(scanner, "disk_detail") as detail:
            detail.return_value = bad
            code = scanner.cmd_fix(type("A", (), {
                "disk": "dsk-0000000000000001", "disk_name": None,
                "revoke_token": None, "revoke_delegation": True,
                "yes": False,
            })())
        self.assertEqual(code, 0)
        dele.assert_not_called()


class TestNoSecretsLeaked(StateDirMixin):
    def test_token_secret_never_written(self):
        """A long token secret must not appear in scans.jsonl or the report."""
        secret = "adt_SUPERSECRETVALUE0123456789abcdef"
        disk = load("healthy.json")
        disk["authorizedUsers"] = [{
            "type": "token", "nickname": "leaky", "token": secret,
            "identifier": "e" * 32, "createdAt": "2026-12-01T00:00:00Z",
            "readOnly": False, "status": "active",
        }]
        f = scanner.STATE_DIR / "disk.json"
        f.write_text(json.dumps(disk))
        run_scan("scan", "--from-file", str(f))

        for name in ("scans.jsonl", "latest-report.md"):
            p = scanner.STATE_DIR / name
            self.assertTrue(p.exists(), f"{name} not written")
            self.assertNotIn(secret, p.read_text(),
                             f"{name} leaked the token secret")


if __name__ == "__main__":
    unittest.main()
