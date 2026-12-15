"""Tests for acceptance, webhook, rotation, audit log, regions, outputs."""
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import acceptance      # noqa: E402
import render_outputs  # noqa: E402
import scanner         # noqa: E402

FIXTURES = Path(__file__).resolve().parent / "fixtures"
NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)


def load(name):
    return json.loads((FIXTURES / name).read_text())


def run(*argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = scanner.main(list(argv))
    return code, out.getvalue(), err.getvalue()


class TempState(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = scanner.STATE_DIR
        scanner.STATE_DIR = Path(self._tmp.name)

    def tearDown(self):
        scanner.STATE_DIR = self._orig
        self._tmp.cleanup()


# ------------------------------------------------------------------ acceptance

class TestAcceptance(TempState):
    def test_add_requires_reason(self):
        ok, msg = acceptance.add(scanner.STATE_DIR, "flapping", "hack", "", "2027-01-01")
        self.assertFalse(ok)
        self.assertIn("reason", msg)

    def test_add_requires_until(self):
        ok, msg = acceptance.add(scanner.STATE_DIR, "flapping", "hack", "ok", "")
        self.assertFalse(ok)
        self.assertIn("until", msg)

    def test_rejects_far_future(self):
        far = (datetime.now(timezone.utc).date() + timedelta(days=400)).isoformat()
        ok, msg = acceptance.add(scanner.STATE_DIR, "flapping", "hack", "why", far)
        self.assertFalse(ok)
        self.assertIn("180", msg)

    def test_rejects_past(self):
        past = (datetime.now(timezone.utc).date() - timedelta(days=1)).isoformat()
        ok, _ = acceptance.add(scanner.STATE_DIR, "flapping", "hack", "why", past)
        self.assertFalse(ok)

    def test_add_and_remove(self):
        until = (datetime.now(timezone.utc).date() + timedelta(days=7)).isoformat()
        ok, _ = acceptance.add(scanner.STATE_DIR, "flapping", "hack", "noisy", until)
        self.assertTrue(ok)
        self.assertIn("flapping", acceptance.active_for(scanner.STATE_DIR, "hack"))
        ok, _ = acceptance.remove(scanner.STATE_DIR, "flapping", "hack")
        self.assertTrue(ok)
        self.assertEqual(acceptance.active_for(scanner.STATE_DIR, "hack"), {})

    def test_remove_missing_fails(self):
        ok, _ = acceptance.remove(scanner.STATE_DIR, "nope", "hack")
        self.assertFalse(ok)

    def test_expired_goes_to_expired_bucket(self):
        data = {"dsk-1::stale-tokens": {
            "check_id": "stale-tokens", "disk": "dsk-1", "reason": "old",
            "until": "2026-01-01", "acceptedAt": "2025-12-01T00:00:00Z"}}
        (scanner.STATE_DIR / "accepted.json").write_text(json.dumps(data))
        self.assertEqual(acceptance.active_for(scanner.STATE_DIR, "dsk-1"), {})
        self.assertIn("stale-tokens",
                      acceptance.expired_for(scanner.STATE_DIR, "dsk-1"))

    def test_accepted_finding_leaves_the_score(self):
        disk = load("client_mismatch.json")
        result = scanner.diagnose(disk, NOW, history=[])
        self.assertEqual(result["score"], 97)   # one warning

        until = (datetime.now(timezone.utc).date() + timedelta(days=7)).isoformat()
        acceptance.add(scanner.STATE_DIR, "client-count-mismatch",
                       disk["id"], "known API quirk", until)
        results = [result]
        scanner.apply_acceptances(results, scanner.STATE_DIR)

        self.assertEqual(results[0]["score"], 100)
        self.assertEqual(len(results[0]["accepted"]), 1)
        self.assertTrue(results[0]["accepted"][0]["accepted"])
        ids = {f["id"] for f in results[0]["findings"]}
        self.assertNotIn("client-count-mismatch", ids)

    def test_accepted_is_ignored_by_fail_on(self):
        disk = load("client_mismatch.json")
        f = scanner.STATE_DIR / "d.json"
        f.write_text(json.dumps(disk))
        until = (datetime.now(timezone.utc).date() + timedelta(days=7)).isoformat()
        acceptance.add(scanner.STATE_DIR, "client-count-mismatch", disk["id"],
                       "known", until)
        code, _, _ = run("scan", "--from-file", str(f), "--no-save",
                         "--fail-on", "warning")
        self.assertEqual(code, 0)

    def test_expired_acceptance_counts_again(self):
        disk = load("client_mismatch.json")
        data = {f"{disk['id']}::client-count-mismatch": {
            "check_id": "client-count-mismatch", "disk": disk["id"],
            "reason": "old", "until": "2026-01-01",
            "acceptedAt": "2025-12-01T00:00:00Z"}}
        (scanner.STATE_DIR / "accepted.json").write_text(json.dumps(data))

        results = [scanner.diagnose(disk, NOW, history=[])]
        scanner.apply_acceptances(results, scanner.STATE_DIR)
        ids = {f["id"]: f for f in results[0]["findings"]}
        self.assertIn("client-count-mismatch", ids)
        self.assertIn("expired", ids["client-count-mismatch"]["detail"])


# ------------------------------------------------------------------ webhook

class TestWebhook(TempState):
    def test_payload_slack_vs_discord(self):
        new = [{"name": "d", "severity": "warning", "title": "t"}]
        slack = scanner._webhook_payload("https://hooks.slack.com/x", new)
        discord = scanner._webhook_payload("https://discord.com/api/webhooks/x", new)
        self.assertIn("text", slack)
        self.assertIn("content", discord)

    def test_nothing_new_sends_nothing(self):
        with mock.patch.object(scanner.urllib.request, "urlopen") as uo:
            ok = scanner.notify("https://hooks.slack.com/x", [])
        self.assertTrue(ok)
        uo.assert_not_called()

    def test_failure_never_raises(self):
        with mock.patch.object(scanner.urllib.request, "urlopen",
                               side_effect=OSError("boom")), \
             mock.patch.object(scanner.time, "sleep"):
            ok = scanner.notify("https://hooks.slack.com/x",
                                [{"name": "d", "severity": "warning", "title": "t"}])
        self.assertFalse(ok)

    def test_first_scan_sends_nothing(self):
        """With no prior history there is nothing to compare, so no alert."""
        disk = load("client_mismatch.json")
        f = scanner.STATE_DIR / "d.json"
        f.write_text(json.dumps(disk))
        # _new_findings returns [] only when history is absent; simulate by
        # calling it directly against a clean state dir
        results = [scanner.diagnose(disk, NOW, history=[])]
        self.assertEqual(scanner._new_findings(results), [])

    def test_only_new_findings_reported(self):
        disk = load("client_mismatch.json")
        prev = scanner.diagnose(disk, NOW, history=[])
        scanner.save_history([prev])
        # now a second problem appears
        d2 = load("client_mismatch.json")
        d2["orphanedDelegations"] = [{"id": "x"}]
        cur = scanner.diagnose(d2, NOW, history=[])
        new = scanner._new_findings([cur])
        ids = {n["id"] for n in new}
        self.assertIn("orphaned-delegations", ids)
        self.assertNotIn("client-count-mismatch", ids)

    def test_webhook_url_not_stored(self):
        disk = load("healthy.json")
        f = scanner.STATE_DIR / "d.json"
        f.write_text(json.dumps(disk))
        url = "https://hooks.slack.com/services/SECRETPART"
        with mock.patch.object(scanner, "notify", return_value=True):
            run("scan", "--from-file", str(f), "--notify-webhook", url)
        for name in ("latest-report.md", "scans.jsonl"):
            p = scanner.STATE_DIR / name
            if p.exists():
                self.assertNotIn("SECRETPART", p.read_text())


# ------------------------------------------------------------------ rotation

class TestRotation(TempState):
    def test_rotation_keeps_newest(self):
        for i in range(5):
            scanner.save_history([{"disk": f"dsk-{i}", "name": "d",
                                   "region": "r", "score": 100, "findings": []}],
                                 keep=3)
        recs = scanner.load_history(window=0)
        self.assertEqual(len(recs), 3)
        self.assertEqual(recs[-1]["results"][0]["disk"], "dsk-4")

    def test_schema_version_present(self):
        scanner.save_history([])
        recs = scanner.load_history(window=0)
        self.assertEqual(recs[0]["schema_version"], scanner.SCHEMA_VERSION)

    def test_chmod_failure_does_not_crash(self):
        with mock.patch.object(scanner.os, "chmod", side_effect=OSError("nope")):
            p = scanner.save_history([{"disk": "d", "name": "n",
                                       "region": "r", "score": 100, "findings": []}])
        self.assertTrue(p.exists())

    def test_records_are_mode_600(self):
        p = scanner.save_history([{"disk": "d", "name": "n", "region": "r",
                                   "score": 100, "findings": []}])
        self.assertEqual(p.stat().st_mode & 0o777, 0o600)


# ------------------------------------------------------------------ audit log

class TestFixAudit(TempState):
    def _args(self, **kw):
        base = {"disk": "dsk-test", "disk_name": None, "revoke_token": None,
                "revoke_delegation": False, "yes": False}
        base.update(kw)
        return type("A", (), base)()

    def test_dry_run_is_logged(self):
        with mock.patch.object(scanner, "disk_detail",
                               return_value=load("healthy.json")):
            scanner.cmd_fix(self._args(revoke_token="healthy-token"))
        p = scanner.STATE_DIR / "fixes.jsonl"
        self.assertTrue(p.exists())
        rec = json.loads(p.read_text().splitlines()[0])
        self.assertTrue(rec["dry_run"])
        self.assertEqual(rec["result"], "dry-run")
        self.assertEqual(rec["action"], "revoke-token")
        self.assertIn("user", rec)
        self.assertIn("host", rec)

    def test_redaction_keeps_only_twelve_chars(self):
        ident = "0123456789abcdef0123456789abcdef"
        self.assertEqual(scanner._redact(ident), "0123456789ab…")
        self.assertNotIn(ident[13:], scanner._redact(ident))

    def test_applied_fix_logs_http_status(self):
        with mock.patch.object(scanner, "disk_detail",
                               return_value=load("healthy.json")), \
             mock.patch.object(scanner, "api_delete", return_value=(200, "")):
            scanner.cmd_fix(self._args(revoke_token="healthy-token", yes=True))
        p = scanner.STATE_DIR / "fixes.jsonl"
        rec = json.loads(p.read_text().splitlines()[0])
        self.assertFalse(rec["dry_run"])
        self.assertEqual(rec["result"], "ok")
        self.assertEqual(rec["http"], 200)

    def test_history_fixes_renders(self):
        with mock.patch.object(scanner, "disk_detail",
                               return_value=load("healthy.json")):
            scanner.cmd_fix(self._args(revoke_token="healthy-token"))
        code, out, _ = run("history", "--fixes")
        self.assertEqual(code, 0)
        self.assertIn("FIX HISTORY", out)
        self.assertIn("revoke-token", out)


# ------------------------------------------------------------------ regions

class TestRegions(TempState):
    def test_region_map_matches_the_sdk(self):
        self.assertEqual(len(scanner.REGIONS), 4)
        for name, host in scanner.REGIONS.items():
            self.assertTrue(host.startswith("https://control."))
            self.assertIn("prod.archil.com", host)

    def test_one_region_failing_does_not_abort(self):
        calls = {"n": 0}

        def fake_list():
            calls["n"] += 1
            if calls["n"] == 1:
                raise SystemExit("boom")
            return [load("healthy.json")]

        with mock.patch.object(scanner, "list_disks", side_effect=fake_list), \
             mock.patch.object(scanner, "disk_detail", return_value=load("healthy.json")):
            code, out, err = run("scan", "--all-regions", "--no-save")
        self.assertEqual(code, 2)          # a region errored
        self.assertEqual(calls["n"], len(scanner.REGIONS))


# ------------------------------------------------------------------ outputs

class TestOutputs(TempState):
    def setUp(self):
        super().setUp()
        self.results = [scanner.diagnose(load("client_mismatch.json"), NOW, history=[])]

    def test_prometheus_format(self):
        p = scanner.STATE_DIR / "metrics.prom"
        render_outputs.prometheus(self.results, NOW, p)
        text = p.read_text()
        self.assertIn("disk_scanner_score{", text)
        self.assertIn("disk_scanner_findings{", text)
        self.assertIn("disk_scanner_active_bytes{", text)
        self.assertIn("# TYPE disk_scanner_score gauge", text)

    def test_html_has_no_javascript(self):
        out = render_outputs.html_page(self.results, NOW)
        self.assertNotIn("<script", out.lower())
        self.assertIn("<style>", out)

    def test_html_escapes_injection(self):
        evil = {"disk": "<script>alert(1)</script>", "name": "<b>x</b>",
                "region": "r", "score": 50,
                "findings": [{"id": "x", "severity": "warning",
                              "title": "<img src=x onerror=alert(1)>",
                              "detail": "a & b < c"}]}
        out = render_outputs.html_page([evil], NOW)
        self.assertNotIn("<script>alert(1)</script>", out)
        self.assertNotIn("<img src=x onerror", out)
        self.assertIn("&lt;script&gt;", out)
        self.assertIn("&amp;", out)

    def test_format_flag_writes_file(self):
        f = scanner.STATE_DIR / "d.json"
        f.write_text(json.dumps(load("healthy.json")))
        code, out, _ = run("scan", "--from-file", str(f), "--format", "html")
        self.assertEqual(code, 0)
        self.assertTrue((scanner.STATE_DIR / "report.html").exists())


if __name__ == "__main__":
    unittest.main()
