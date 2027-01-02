"""Unit tests for NOVA v2.2 scope guard, redirect follower, double-tap verify, JS diff, and AI report gate."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import ai_brief  # noqa: E402
import js_intel  # noqa: E402
import nova  # noqa: E402
import scope_guard  # noqa: E402


class TestScopeGuard(unittest.TestCase):
    def test_explicit_subdomains_and_exclusions(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "adobe.txt").write_text(
                "\n".join(
                    [
                        "# Adobe Intigriti scope",
                        "acrobat.adobe.com",
                        "*.example.org",
                        "!staging.acrobat.adobe.com",
                        "!*.blog.example.org",
                        "!regex:^sandbox-[0-9]+\\.",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            policy = scope_guard.load_program_policy("adobe", tdir)

            self.assertTrue(policy.in_scope("acrobat.adobe.com"))
            self.assertTrue(policy.in_scope("https://api.acrobat.adobe.com/v1/docs"))
            self.assertFalse(policy.in_scope("captivateprimeazdev.adobe.com"))
            self.assertFalse(policy.in_scope("staging.acrobat.adobe.com"))
            self.assertTrue(policy.in_scope("app.example.org"))
            self.assertFalse(policy.in_scope("news.blog.example.org"))
            self.assertFalse(policy.in_scope("sandbox-12.example.org"))

    def test_audit_preserves_subdomains_and_excludes(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "adobe.txt"
            p.write_text(
                "# Adobe\nacrobat.adobe.com\n!dev.acrobat.adobe.com\nbad line!\n",
                encoding="utf-8",
            )
            status, inc_cnt, exc_cnt, invalid = scope_guard.audit_target_file(p)
            self.assertEqual(status, "FIXED")
            self.assertEqual(inc_cnt, 1)
            self.assertEqual(exc_cnt, 1)
            self.assertEqual(invalid, ["bad line!"])
            content = p.read_text(encoding="utf-8")
            self.assertIn("acrobat.adobe.com", content)
            self.assertIn("!dev.acrobat.adobe.com", content)

    def test_focus_programs_loader(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "boozt.txt").write_text("boozt.com\n", encoding="utf-8")
            (tdir / "bykea.txt").write_text("bykea.net\n", encoding="utf-8")
            (tdir / "_focus.txt").write_text("# comment\nboozt\nmissing\nbykea\n", encoding="utf-8")
            self.assertEqual(scope_guard.load_focus_programs(tdir), ["boozt", "bykea"])


class TestJsIntel(unittest.TestCase):
    def test_canonical_js_key_and_vendor_filter(self):
        k1 = js_intel.canonical_js_key("https://app.target.com/assets/main.a1b2c3d4.js?v=1")
        k2 = js_intel.canonical_js_key("https://app.target.com/assets/main.99887766.js?v=2")
        self.assertEqual(k1, k2)
        self.assertTrue(js_intel.is_vendor_js("https://cdn.target.com/js/jquery-3.7.1.min.js"))
        self.assertTrue(
            js_intel.is_vendor_js("https://form.target.com/assets/js/bank-account-validator.min.js")
        )

    def test_diff_js_bundle_detects_new_routes_across_deploy_hashes(self):
        state: dict = {}
        js_v1 = 'const a = "/api/v1/public/status";'
        entry1, diff1 = js_intel.diff_js_bundle(
            "https://app.target.com/assets/app.1111aaaa.js", js_v1, state, is_interesting_host=True
        )
        self.assertIsNotNone(entry1)
        self.assertIsNone(diff1)
        state[js_intel.canonical_js_key("https://app.target.com/assets/app.1111aaaa.js")] = entry1

        js_v2 = (
            'const a = "/api/v1/public/status"; '
            'const b = "/api/internal/v2/exportUsers"; '
            'const m = "mutation ImpersonateTenant"; '
            '//# sourceMappingURL=app.2222bbbb.js.map'
        )
        entry2, diff2 = js_intel.diff_js_bundle(
            "https://app.target.com/assets/app.2222bbbb.js", js_v2, state, is_interesting_host=True
        )
        self.assertIsNotNone(entry2)
        self.assertIsNotNone(diff2)
        self.assertTrue(diff2["is_update"])
        self.assertIn("/api/internal/v2/exportUsers", diff2["added_routes"])
        self.assertIn("ImpersonateTenant", diff2["added_ops"])
        self.assertIn("Previous SHA256:", diff2["response_evidence"])

    def test_secret_scanner_suppresses_fp_and_low_entropy(self):
        tok_prefix = "gh" + "p_"
        fp_js = f'/* example placeholder */ const k = "{tok_prefix}1234567890abcdef1234567890abcdef1234";'
        self.assertEqual(js_intel.scan_js_secrets(fp_js, "https://app.target.com/app.js"), [])

        ones = "1" * 36
        low_ent = f'window.__CFG__ = {{ token: "{tok_prefix}{ones}" }};'
        self.assertEqual(js_intel.scan_js_secrets(low_ent, "https://app.target.com/app.js"), [])

        real_tok = tok_prefix + "a9K3mP7xQ2vL8nR4tY6wZ1bC5dF0gH2jK9mN"
        real_js = f'window.__CFG__ = {{ token: "{real_tok}" }};'
        hits = js_intel.scan_js_secrets(real_js, "https://app.target.com/app.js")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["type"], "js-secret")
        self.assertIn("GET /app.js HTTP/1.1", hits[0]["request_evidence"])


class TestNovaV22(unittest.TestCase):
    def test_probe_host_follows_same_host_redirect_and_extracts_modulepreload_js(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["demo.org"])

        def fake_http_get(url, **kwargs):
            resp = MagicMock()
            if url == "https://app.demo.org/":
                resp.status_code = 302
                resp.headers = {"Location": "/dashboard", "Content-Type": "text/plain"}
                resp._nova_body = b""
                return resp, None
            if url == "https://app.demo.org/dashboard":
                resp.status_code = 200
                resp.headers = {"Content-Type": "text/html; charset=utf-8", "Server": "nginx"}
                resp._nova_body = (
                    b'<html><head><title>App Dashboard</title>'
                    b'<link rel="modulepreload" href="/assets/index.a1b2c3.mjs">'
                    b'</head><body>Welcome</body></html>'
                )
                return resp, None
            if "nova-random-probe-" in url:
                resp.status_code = 404
                resp.headers = {"Content-Type": "text/html"}
                resp._nova_body = b"Not found"
                return resp, None
            return None, "unexpected"

        with (
            patch.object(nova, "resolve_a", return_value=["93.184.216.34"]),
            patch.object(nova, "http_get", side_effect=fake_http_get),
        ):
            res = nova.probe_host("app.demo.org", policy)
            self.assertIsNotNone(res)
            self.assertEqual(res["http_status"], 200)
            self.assertEqual(res["title"], "App Dashboard")
            self.assertEqual(res["scripts"], ["https://app.demo.org/assets/index.a1b2c3.mjs"])

    def test_double_tap_exposure_rejects_catchall_and_accepts_real_env(self):
        def fake_catchall_http(url, **kwargs):
            r = MagicMock()
            r.status_code = 200
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"DB_PASSWORD=super_secret_prod_db_99182\n"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_catchall_http):
            # Canary returns identical body -> must be rejected as catch-all
            self.assertEqual(nova.check_exposures("https://api.demo.org", False), [])

        def fake_real_env_http(url, **kwargs):
            r = MagicMock()
            if url.endswith("/.env"):
                r.status_code = 200
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"INTERNAL_DB_PASS=99a88b77c66d55e44f33g22h11j00k\n"
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"404 Not Found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_real_env_http):
            hits = nova.check_exposures("https://api.demo.org", False)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "exposure")
            self.assertIn("GET /.env HTTP/1.1", hits[0]["request_evidence"])

    def test_dual_doh_takeover_ignores_elb_and_verifies_claimable(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["demo.org"])

        # Non-claimable ELB should return None (never clutter findings)
        with patch.object(
            nova, "dns_lookup", return_value=(["internal-123.us-east-1.elb.amazonaws.com"], [])
        ):
            self.assertIsNone(nova.check_takeover("old.demo.org", policy))

        # Claimable Azure service verified on both Cloudflare and Google DoH
        def fake_dual_dns(host, resolver_url=""):
            if host == "dev.demo.org":
                return (["abandoned-app.azurewebsites.net"], [])
            return ([], [])

        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dual_dns),
            patch.object(nova, "_has_azure_asuid_lock", return_value=False),
        ):
            hit = nova.check_takeover("dev.demo.org", policy)
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "takeover")
            self.assertIn("Cloudflare DoH", hit["response_evidence"])
            self.assertIn("Google DoH", hit["response_evidence"])

    def test_monitor_queue_preserves_overflow_hosts(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            (tdir / "demo.txt").write_text("demo.test\n", encoding="utf-8")
            merge_file = root / "subfinder.txt"
            merge_file.write_text(
                "\n".join(
                    [
                        "a.demo.test",
                        "b.demo.test",
                        "dev-api.demo.test",
                        "c.demo.test",
                        "admin.demo.test",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", []),
                patch.object(nova, "MAX_NEW_PROBE", 2),
            ):
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=str(merge_file)))
                batch1 = (ddir / "demo" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                rem1 = (sdir / "demo.queue.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(batch1), 2)
                self.assertEqual(len(rem1), 3)
                self.assertEqual(sorted(batch1), ["admin.demo.test", "dev-api.demo.test"])

                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                batch2 = (ddir / "demo" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                rem2 = (sdir / "demo.queue.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(batch2), 2)
                self.assertEqual(len(rem2), 1)

    def test_backlog_seeder_wakes_legacy_subs_once(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (tdir / "legacy.txt").write_text("legacy.org\n", encoding="utf-8")
            # Simulate legacy v2.0 state: subs.txt populated, but hosts.json and queue.txt empty
            (sdir / "legacy.subs.txt").write_text(
                "dev-api.legacy.org\nadmin.legacy.org\nstatic.legacy.org\n",
                encoding="utf-8",
            )

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", []),
                patch.object(nova, "MAX_NEW_PROBE", 2),
            ):
                nova.cmd_monitor(argparse.Namespace(program="legacy", merge_file=None))
                batch1 = (ddir / "legacy" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                rem1 = (sdir / "legacy.queue.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(sorted(batch1), ["admin.legacy.org", "dev-api.legacy.org"])
                self.assertEqual(rem1, ["static.legacy.org"])

                # Drain remaining 1 queued host
                nova.cmd_monitor(argparse.Namespace(program="legacy", merge_file=None))
                batch2 = (ddir / "legacy" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(batch2, ["static.legacy.org"])

                # Third run: queue is now empty and _seeded=True, so it must NOT re-seed dead hosts
                nova.cmd_monitor(argparse.Namespace(program="legacy", merge_file=None))
                batch3 = (ddir / "legacy" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(batch3, [])

    def test_verify_extracted_routes_drops_403_and_reports_unauth_200_json(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://portal.demo.org/api/internal/users":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = (
                    b'{"users":[{"id":1,"email":"admin@demo.org","role":"superadmin"}]}'
                )
                return r, None
            if url == "https://portal.demo.org/api/internal/locked":
                r.status_code = 403
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":{"message":"missing session cookie"}}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"error":"not found"}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_http):
            # 403 route must return 0 findings
            self.assertEqual(
                nova.verify_extracted_routes(
                    "https://portal.demo.org/app.js", ["/api/internal/locked"], policy
                ),
                [],
            )
            # 200 OK JSON with sensitive fields + 404 canary must emit unauth-api
            hits = nova.verify_extracted_routes(
                "https://portal.demo.org/app.js", ["/api/internal/users"], policy
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "unauth-api")
            self.assertIn("admin@demo.org", hits[0]["response_evidence"])

    def test_verify_cloud_assets_detects_unclaimed_s3_and_open_firebase(self):
        js_code = (
            'const assets = "https://legacy-assets-prod-99.s3.amazonaws.com/logo.png"; '
            'const fbOpen = "https://corp-staging-rtdb.firebaseio.com"; '
            'const fbLocked = "https://corp-locked-rtdb.firebaseio.com";'
        )
        extracted = js_intel.extract_cloud_urls(js_code)
        self.assertEqual(extracted["s3_urls"], ["https://legacy-assets-prod-99.s3.amazonaws.com"])
        self.assertEqual(len(extracted["firebase_urls"]), 2)

        def fake_cloud_http(url, **kwargs):
            r = MagicMock()
            if "legacy-assets-prod-99.s3.amazonaws.com" in url:
                r.status_code = 404
                r.headers = {"Content-Type": "application/xml"}
                r._nova_body = b"<Error><Code>NoSuchBucket</Code></Error>"
                return r, None
            if "corp-staging-rtdb.firebaseio.com" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"users":true,"admin_config":true}'
                return r, None
            if "corp-locked-rtdb.firebaseio.com" in url:
                r.status_code = 401
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":"Permission denied"}'
                return r, None
            return None, "unexpected"

        with patch.object(nova, "http_get", side_effect=fake_cloud_http):
            hits = nova.verify_cloud_assets("https://app.demo.org/main.js", js_code)
            types = [h["type"] for h in hits]
            self.assertEqual(types, ["cloud-takeover", "cloud-exposure"])

    def test_ai_gatekeeper_rejects_fp_and_generates_ready_report_for_valid(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdir, fdir = root / "state", root / "findings"
            sdir.mkdir()
            fdir.mkdir()

            fp_candidate = {
                "type": "exposure",
                "url": "https://www.demo.org/.env",
                "host": "www.demo.org",
                "severity_hint": "critical",
                "confidence": "strong",
                "evidence": "KEY=val",
                "request_evidence": "GET /.env HTTP/1.1",
                "response_evidence": "HTTP/1.1 200 OK\n\n<!DOCTYPE html><html>Attention Required! | Cloudflare</html>",
            }
            valid_candidate = {
                "type": "takeover",
                "url": "https://stage.demo.org",
                "host": "stage.demo.org",
                "severity_hint": "high",
                "confidence": "strong",
                "evidence": "Dual-DoH verified dangling CNAME: stage.demo.org -> stage-demo.azurewebsites.net",
                "request_evidence": "$ dig stage.demo.org CNAME +short",
                "response_evidence": "Cloudflare DoH: NXDOMAIN\nGoogle DoH: NXDOMAIN",
            }

            mock_groq_resp = MagicMock()
            mock_groq_resp.status_code = 200
            mock_groq_resp.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "verdict": "VALID",
                                    "confidence_score": 94,
                                    "rejection_reason": "",
                                    "title": "Subdomain Takeover on stage.demo.org via Dangling Azure CNAME",
                                    "severity": "high",
                                    "summary": "The subdomain stage.demo.org points to an unclaimed Azure App Service.",
                                    "technical_analysis": "Both Cloudflare and Google DoH confirm NXDOMAIN.",
                                    "steps_to_reproduce": [
                                        "1. Query CNAME for stage.demo.org",
                                        "2. Confirm NXDOMAIN on stage-demo.azurewebsites.net",
                                    ],
                                    "impact": "Arbitrary content hosting under stage.demo.org.",
                                    "remediation": "Remove the dangling CNAME record.",
                                }
                            )
                        }
                    }
                ]
            }

            with (
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.dict("os.environ", {"NVIDIA_API_KEY": "test-nvidia-key"}),
                patch("ai_brief.requests.post", return_value=mock_groq_resp),
            ):
                saved = nova._persist_findings("demo", [fp_candidate, valid_candidate])
                self.assertEqual(saved, 1)
                day_dir = fdir / nova.today_str() / "demo"
                reports = list(day_dir.glob("REPORT-*.md"))
                self.assertEqual(len(reports), 1)
                report_text = reports[0].read_text(encoding="utf-8")
                self.assertIn("# Subdomain Takeover on stage.demo.org", report_text)
                self.assertIn("94/100 (VALIDATED)", report_text)
                self.assertIn("Cloudflare DoH: NXDOMAIN", report_text)

    def test_per_host_cap_allows_full_verify_and_same_host_js(self):
        self.assertGreaterEqual(nova.PER_HOST_CAP, 40)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("demo.org\n", encoding="utf-8")
            probe_rec = {
                "host": "app.demo.org",
                "url": "https://app.demo.org/",
                "http_status": 200,
                "catchall": False,
                "scripts": ["https://app.demo.org/assets/main.js"],
                "body": "<html></html>",
            }
            (ddir / "demo" / "probe.jsonl").write_text(json.dumps(probe_rec) + "\n", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")

            gl_prefix = "gl" + "pat-"
            tok = gl_prefix + "a9K3mP7xQ2vL8nR4tY6wZ1bC"
            seen_urls = []

            def fake_requests_req(method, url, **kwargs):
                seen_urls.append(url)
                resp = MagicMock()
                resp.headers = {"Content-Type": "text/plain"}
                if url == "https://app.demo.org/assets/main.js":
                    resp.status_code = 200
                    resp.headers = {"Content-Type": "application/javascript"}
                    resp.iter_content.return_value = [f'const cfg = "{tok}";'.encode("utf-8")]
                    return resp
                resp.status_code = 404
                resp.iter_content.return_value = [b"404"]
                return resp

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "REQ_DELAY", 0.0),
                patch("nova.requests.request", side_effect=fake_requests_req),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )
                self.assertIn("https://app.demo.org/assets/main.js", seen_urls)
                js_saved = json.loads((sdir / "demo.js.json").read_text(encoding="utf-8"))
                self.assertEqual(len(js_saved), 1)
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-js-secret-*.md"))
                self.assertEqual(len(reports), 1)

    def test_verify_scans_404_api_hosts_and_openapi_routes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("demo.org\n", encoding="utf-8")
            probe_rec = {
                "host": "api-stg.demo.org",
                "url": "https://api-stg.demo.org/",
                "http_status": 404,
                "catchall": False,
                "scripts": [],
                "body": '{"status":404,"error":"Not Found"}',
            }
            (ddir / "demo" / "probe.jsonl").write_text(json.dumps(probe_rec) + "\n", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://api-stg.demo.org/openapi.json":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = json.dumps(
                        {"openapi": "3.0.1", "paths": {"/api/v1/users/export": {"get": {}}}}
                    ).encode("utf-8")
                    return r, None
                if url == "https://api-stg.demo.org/api/v1/users/export":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'{"users":[{"email":"ops@demo.org","phone":"+15550199"}]}'
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":"not found"}'
                return r, None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-unauth-api-*.md"))
                self.assertEqual(len(reports), 1)

    def test_hidden_sourcemap_and_non_keyword_host_routes_are_verified(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["demo.org"])
        js_state: dict = {}
        shp_prefix = "shp" + "at_"
        secret_tok = shp_prefix + "a1b2c3d4e5f60718293a4b5c6d7e8f90"

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://merchant.demo.org/static/main.js":
                r.status_code = 200
                r.headers = {"Content-Type": "application/javascript"}
                r._nova_body = b'const api = "/api/v1/public/ping"; console.log(api);'
                return r, None
            if url == "https://merchant.demo.org/static/main.js.map":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = (
                    f'{{"version":3,"sources":["env.ts"],"sourcesContent":["const k = \\"{secret_tok}\\";"]}}'
                ).encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"404"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_http):
            hits = nova._fetch_and_analyze_js(
                [("https://merchant.demo.org/static/main.js", False)],
                policy,
                js_state,
                run_diff=True,
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "js-secret")
            self.assertEqual(hits[0]["url"], "https://merchant.demo.org/static/main.js.map")

    def test_ai_gate_blocks_bare_sourcemap_and_mutationless_graphql(self):
        is_fp_sm, _ = ai_brief.deterministic_fp_check({"type": "sourcemap", "url": "https://a.com/a.js.map"})
        self.assertTrue(is_fp_sm)
        is_fp_hc, _ = ai_brief.deterministic_fp_check(
            {
                "type": "host-change",
                "url": "https://dev.loom.com/",
                "response_evidence": "Previous State: HTTP 403 (title: Vercel Security Checkpoint)",
            }
        )
        self.assertTrue(is_fp_hc)
        is_fp_gql_med, _ = ai_brief.deterministic_fp_check(
            {"type": "graphql", "confidence": "medium", "url": "https://a.com/graphql"}
        )
        self.assertTrue(is_fp_gql_med)
        is_fp_gql_strong, _ = ai_brief.deterministic_fp_check(
            {
                "type": "graphql",
                "confidence": "strong",
                "url": "https://wildcard.website.bokundemo.com/api/graphql",
            }
        )
        self.assertTrue(is_fp_gql_strong)

    def test_cloud_exposure_filters_third_party_static_banners_and_public_pricingfeed(self):
        kayak_js = 'const img = "https://storage.googleapis.com/crowdriff-static/banner.png";'
        deriv_js = 'const fb = "https://deriv-static-pricingfeedv2.firebaseio.com";'
        corp_js = 'const rtdb = "https://corp-staging-rtdb.firebaseio.com";'

        def fake_cloud_http(url, **kwargs):
            r = MagicMock()
            if "crowdriff-static" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/xml"}
                r._nova_body = (
                    b"<ListBucketResult><Name>crowdriff-static</Name>"
                    b"<Contents><Key>/console/v4/collector/10269/banner_08a35ff8.png</Key></Contents>"
                    b"<Contents><Key>/console/v4/collector/10269/banner_6f4f0160.jpg</Key></Contents>"
                    b"</ListBucketResult>"
                )
                return r, None
            if "deriv-static-pricingfeedv2.firebaseio.com" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"eu":true,"n8n":true,"row":true}'
                return r, None
            if "corp-staging-rtdb.firebaseio.com" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"users":true,"admin_config":true}'
                return r, None
            return None, "unexpected"

        with patch.object(nova, "http_get", side_effect=fake_cloud_http):
            self.assertEqual(
                nova.verify_cloud_assets("http://rights.kayak.com/app.js", kayak_js, program="kayak"),
                [],
            )
            self.assertEqual(
                nova.verify_cloud_assets("https://staging.deriv.com/app.js", deriv_js, program="deriv"),
                [],
            )
            hits = nova.verify_cloud_assets("https://app.demo.org/app.js", corp_js, program="demo")
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "cloud-exposure")

    def test_scope_sync_filters_paid_wildcards_and_shared_hosting(self):
        import scope_sync

        self.assertIsNone(scope_sync._extract_clean_host("*.myshopify.com"))
        self.assertIsNone(scope_sync._extract_clean_host("*.s3.amazonaws.com"))
        self.assertEqual(scope_sync._extract_clean_host("*.acorns.com"), "*.acorns.com")

        h1_sample = [
            {
                "handle": "midtier_saas",
                "submission_state": "open",
                "offers_bounties": True,
                "url": "https://hackerone.com/midtier_saas",
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "*.midtiersaas.io",
                            "asset_type": "WILDCARD",
                            "eligible_for_bounty": True,
                            "eligible_for_submission": True,
                            "max_severity": "critical",
                        },
                        {
                            "asset_identifier": "*.vdp-only.io",
                            "asset_type": "WILDCARD",
                            "eligible_for_bounty": False,
                            "eligible_for_submission": True,
                            "max_severity": "high",
                        },
                    ],
                    "out_of_scope": [{"asset_identifier": "status.midtiersaas.io"}],
                },
            }
        ]
        parsed = scope_sync._parse_hackerone(h1_sample)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["wildcards"], ["*.midtiersaas.io"])
        self.assertEqual(parsed[0]["excludes"], ["status.midtiersaas.io"])

    def test_check_cors_rejects_empty_dsn_ping_and_accepts_stateful_leak(self):
        def fake_empty_cors(url, **kwargs):
            r = MagicMock()
            r.status_code = 200
            r.headers = {
                "Access-Control-Allow-Origin": "https://nova-cors-canary.example.com",
                "Access-Control-Allow-Credentials": "true",
                "Content-Length": "0",
            }
            r._nova_body = b""
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_empty_cors):
            self.assertIsNone(nova.check_cors("https://2vwv4gxx2x-dsn.algolia.net/"))

        def fake_real_cors(url, **kwargs):
            r = MagicMock()
            r.status_code = 200
            r.headers = {
                "Access-Control-Allow-Origin": "https://nova-cors-canary.example.com",
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin, Cookie",
            }
            r._nova_body = b'{"email":"ceo@demo.org","token":"sess_live_991"}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_real_cors):
            hit = nova.check_cors("https://api.demo.org/v1/me")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "cors")

    def test_ai_gatekeeper_fails_over_across_nvidia_models(self):
        candidate = {
            "program": "etoro-mbb-og",
            "type": "takeover",
            "url": "https://candle-src.etoro.com",
            "host": "candle-src.etoro.com",
            "severity_hint": "high",
            "confidence": "strong",
            "evidence": "Dual-DoH NXDOMAIN on prod-candle.trafficmanager.net",
            "request_evidence": "dig candle-src.etoro.com CNAME +short",
            "response_evidence": "Cloudflare DoH: NXDOMAIN\nGoogle DoH: NXDOMAIN",
        }
        seen_models = []

        def fake_post(url, **kwargs):
            model = kwargs["json"]["model"]
            seen_models.append(model)
            self.assertEqual(url, ai_brief.NVIDIA_API_URL)
            self.assertEqual(kwargs["json"]["response_format"], {"type": "json_object"})
            resp = MagicMock()
            if model == ai_brief.VALIDATOR_NVIDIA_MODELS[0]:
                resp.status_code = 429
                return resp
            resp.status_code = 200
            resp.json.return_value = {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "verdict": "VALID",
                                    "confidence_score": 96,
                                    "rejection_reason": "",
                                    "title": "Subdomain Takeover via Dangling Azure Traffic Manager on candle-src.etoro.com",
                                    "severity": "high",
                                    "summary": "Verified dangling CNAME to prod-candle.trafficmanager.net.",
                                    "technical_analysis": "Dual-DoH resolvers return NXDOMAIN.",
                                    "steps_to_reproduce": ["1. Query CNAME record"],
                                    "impact": "Subdomain takeover risk under etoro.com.",
                                    "remediation": "Remove dangling CNAME record.",
                                }
                            )
                        }
                    }
                ]
            }
            return resp

        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "test-nvidia-key"}),
            patch("ai_brief.requests.post", side_effect=fake_post),
        ):
            draft = ai_brief.validate_and_draft_report(candidate)
            self.assertIsNotNone(draft)
            self.assertEqual(draft["confidence_score"], 96)
            self.assertEqual(
                seen_models,
                [ai_brief.VALIDATOR_NVIDIA_MODELS[0], ai_brief.VALIDATOR_NVIDIA_MODELS[1]],
            )

    def test_parameterized_routes_and_full_in_scope_urls_are_verified(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://portal.demo.org/api/v1/users/1":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"id":1,"email":"admin@demo.org","is_admin":true,"role":"owner"}'
                return r, None
            if url == "https://api-internal.demo.org/v1/export":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"records":[{"email":"ops@demo.org","client_secret":"s3cr3t_val_9911"}]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"error":"not found"}'
            return r, None

        with (
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.dict("os.environ", {"GROQ_API_KEY": "", "NVIDIA_API_KEY": ""}),
        ):
            hits = nova.verify_extracted_routes(
                "https://portal.demo.org/app.js",
                ["/api/v1/users/{id}"],
                policy,
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["url"], "https://portal.demo.org/api/v1/users/1")

            full_hits = nova.verify_extracted_routes(
                "https://portal.demo.org/app.js",
                ["https://api-internal.demo.org/v1/export"],
                policy,
            )
            self.assertEqual(len(full_hits), 1)
            self.assertEqual(full_hits[0]["url"], "https://api-internal.demo.org/v1/export")

    def test_ai_hunter_discovers_js_endpoints_subdomains_and_host_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            probe_rec = {
                "host": "api-admin.demo.org",
                "url": "https://api-admin.demo.org/",
                "http_status": 404,
                "server": "nginx",
                "title": "Admin API",
                "catchall": False,
                "scripts": ["https://api-admin.demo.org/static/bundle.js"],
                "body": '{"status":404}',
            }
            (ddir / "demo" / "probe.jsonl").write_text(json.dumps(probe_rec) + "\n", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")

            def fake_llm(prompt, max_tokens=1500, fast=False, required_key="verdict"):
                if "hosts" in prompt.lower() and "fingerprint" in prompt.lower():
                    return {"api-admin.demo.org": ["/v2/internal/audit"]}
                if "js hunter" in prompt.lower():
                    return {
                        "endpoints": ["/internal/tenant-dump"],
                        "subdomains": ["legacy-tm.demo.org", "evil.otherdomain.com"],
                        "secrets": [],
                    }
                if "senior hackerone security triager" in prompt.lower():
                    return {
                        "is_public_by_design": False,
                        "relies_on_unproven_speculation": False,
                        "accept_for_bounty": True,
                        "triager_confidence": 94,
                        "na_reason": "",
                    }
                if "triage auditor" in prompt.lower():
                    return {
                        "verdict": "VALID",
                        "confidence_score": 93,
                        "rejection_reason": "",
                        "title": "Unauthenticated Sensitive API Leak via AI Hunter",
                        "severity": "high",
                        "summary": "AI hunter uncovered unauthenticated admin endpoint.",
                        "technical_analysis": "Confirmed 200 OK JSON leak.",
                        "steps_to_reproduce": ["1. GET endpoint"],
                        "impact": "Sensitive data exposure.",
                        "remediation": "Enforce auth.",
                    }
                return None

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://api-admin.demo.org/v2/internal/audit":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'{"users":[{"email":"ceo@demo.org","permissions":["admin"]}]}'
                    return r, None
                if url == "https://api-admin.demo.org/static/bundle.js":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/javascript"}
                    r._nova_body = b'const cfg = fetch(base + "/internal/tenant-dump");'
                    return r, None
                if url == "https://api-admin.demo.org/internal/tenant-dump":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'{"credentials":[{"api_key":"live_secret_9911","email":"root@demo.org"}]}'
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":"not found"}'
                return r, None

            checked_takeover_hosts = []

            def fake_takeover(host, policy):
                checked_takeover_hosts.append(host)
                return None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.object(nova, "check_takeover", side_effect=fake_takeover),
                patch("ai_brief._query_llm_providers", side_effect=fake_llm),
                patch.dict("os.environ", {"GROQ_API_KEY": "", "NVIDIA_API_KEY": "nv-test-key"}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-unauth-api-*.md"))
                self.assertEqual(len(reports), 2)
                self.assertIn("legacy-tm.demo.org", checked_takeover_hosts)
                self.assertNotIn("evil.otherdomain.com", checked_takeover_hosts)

    def test_encrypted_findings_vault_roundtrip_and_tamper_rejection(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            sdir, fdir = root / "state", root / "findings"
            rep_dir = fdir / "2026-11-28" / "demo"
            rep_dir.mkdir(parents=True)
            (rep_dir / "REPORT-demo-takeover-abc.md").write_text(
                "# Confidential Takeover Report\nSecret PoC details", encoding="utf-8"
            )
            (rep_dir / "takeover-abc.json").write_text('{"type":"takeover"}', encoding="utf-8")

            with (
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
            ):
                count = nova.encrypt_findings_vault(secret="unit-test-vault-key")
                self.assertEqual(count, 2)
                enc_text = (sdir / nova.VAULT_FILENAME).read_text(encoding="utf-8")
                self.assertNotIn("Confidential Takeover Report", enc_text)

                with self.assertRaises(ValueError):
                    nova.decrypt_findings_vault(secret="wrong-vault-key", out_dir=root / "out")

                restored = nova.decrypt_findings_vault(
                    secret="unit-test-vault-key", out_dir=root / "restored"
                )
                self.assertEqual(
                    restored,
                    ["2026-11-28/demo/REPORT-demo-takeover-abc.md", "2026-11-28/demo/takeover-abc.json"],
                )
                self.assertEqual(
                    (root / "restored" / "2026-11-28" / "demo" / "REPORT-demo-takeover-abc.md").read_text(
                        encoding="utf-8"
                    ),
                    "# Confidential Takeover Report\nSecret PoC details",
                )

                # Rolling preservation: subsequent run with only a new BRIEFING keeps prior REPORT files
                (rep_dir / "REPORT-demo-takeover-abc.md").unlink()
                (rep_dir / "takeover-abc.json").unlink()
                (fdir / "BRIEFING-2026-12-01.md").write_text("0 findings today", encoding="utf-8")
                count2 = nova.encrypt_findings_vault(secret="unit-test-vault-key")
                self.assertEqual(count2, 3)
                restored2 = nova.decrypt_findings_vault(
                    secret="unit-test-vault-key", out_dir=root / "restored2"
                )
                self.assertIn("2026-11-28/demo/REPORT-demo-takeover-abc.md", restored2)
                self.assertIn("BRIEFING-2026-12-01.md", restored2)

    def test_strict_wildcard_scope_excludes_bare_parent(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            (tdir / "gearset.txt").write_text("*.staging.gearset.com\n", encoding="utf-8")
            policy = scope_guard.load_program_policy("gearset", tdir)
            self.assertFalse(policy.in_scope("staging.gearset.com"))
            self.assertTrue(policy.in_scope("api.staging.gearset.com"))

    def test_public_telemetry_keys_and_authmethods_are_filtered(self):
        self.assertTrue(js_intel.is_public_client_key("POSTHOG_API_KEY", "phc_I1234567890abcdef5ONSm"))
        self.assertFalse(js_intel.is_public_client_key("POSTHOG_PERSONAL_KEY", "phx_RealBackendSecret123456"))
        self.assertTrue(js_intel.is_public_client_key("DreamdataWriteKey", "40027abcdef12345678d3f81"))
        self.assertIsNone(
            nova._build_ai_secret_finding(
                "https://staging.gearset.com/raygun-init.js",
                "rg4js('apiKey', 'KOCa1234567890abcdef12nTA==');",
                "raygunApiKey",
                "KOCa1234567890abcdef12nTA==",
            )
        )

        # AI Gatekeeper rejects pre-login authmethods and Firebase remote_config flag
        self.assertTrue(
            ai_brief.deterministic_fp_check(
                {
                    "type": "unauth-api",
                    "url": "https://www.ai.exodus.com/api/v2/users/authmethods",
                    "response_evidence": 'HTTP/1.1 200\n\n{"password":{"enabled":true},"oidc":{"enabled":true}}',
                }
            )[0]
        )
        self.assertTrue(
            ai_brief.deterministic_fp_check(
                {
                    "type": "cloud-exposure",
                    "url": "https://app-config-prod.firebaseio.com/.json?shallow=true",
                    "response_evidence": 'HTTP/1.1 200\n\n{"remote_config":true}',
                }
            )[0]
        )

        # Canonical JS secret deduplication across version query strings and hashedasset filenames
        f1 = {"type": "js-secret", "url": "https://app.demo.org/main.b3800100.hashedasset.js?v=1", "evidence": "k"}
        f2 = {"type": "js-secret", "url": "https://app.demo.org/main.b932d331.hashedasset.js?v=2", "evidence": "k"}
        self.assertEqual(nova._finding_dedupe_key(f1), nova._finding_dedupe_key(f2))

        # verify_extracted_routes skips /api/v2/users/authmethods even if body contains "password"
        policy = scope_guard.ProgramPolicy(program="exodus", includes=["*.exodus.com"])
        self.assertEqual(
            nova.verify_extracted_routes(
                "https://www.ai.exodus.com/app.js",
                ["/api/v2/users/authmethods"],
                policy,
            ),
            [],
        )

    def test_template_base_and_optional_segment_normalization(self):
        self.assertEqual(
            ai_brief._sanitize_endpoint("${apiUrl}/v2/internal/tenants/${id}"),
            "/v2/internal/tenants/${id}",
        )
        normalized = js_intel.normalize_parameterized_routes(
            ["${apiUrl}/api/account/v2/user/api_keys{/:id}"]
        )
        self.assertIn("/api/account/v2/user/api_keys", normalized)
        self.assertIn("/api/account/v2/user/api_keys/1", normalized)

    def test_retroactive_js_route_sweep_during_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            (ddir / "demo" / "probe.jsonl").write_text("", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")
            (sdir / "demo.js.json").write_text(
                json.dumps(
                    {
                        "https://api.demo.org/main.js": {
                            "last_url": "https://api.demo.org/main.js",
                            "sha256": "abc",
                            "routes": ["/api/v2/user/api_keys{/:id}"],
                            "graphql_ops": [],
                        }
                    }
                ),
                encoding="utf-8",
            )

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://api.demo.org/api/v2/user/api_keys":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'{"users":[{"email":"ops@demo.org","api_key":"live_secret_881"}]}'
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":"not found"}'
                return r, None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )
                saved_js = json.loads((sdir / "demo.js.json").read_text(encoding="utf-8"))
                self.assertTrue(saved_js["https://api.demo.org/main.js"].get("v28_swept"))
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-unauth-api-*.md"))
                self.assertEqual(len(reports), 1)

    def test_hybrid_pick_batch_combines_round_robin_and_backlog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir = root / "targets", root / "state"
            tdir.mkdir()
            sdir.mkdir()
            progs = [f"prog{i:02d}" for i in range(20)]
            for p in progs:
                (tdir / f"{p}.txt").write_text(f"*.{p}.test\n", encoding="utf-8")
            (tdir / "_focus.txt").write_text("\n".join(progs) + "\n", encoding="utf-8")
            # Give prog18 and prog19 huge queues
            (sdir / "prog18.queue.txt").write_text("\n".join(f"h{i}.prog18.test" for i in range(50)), encoding="utf-8")
            (sdir / "prog19.queue.txt").write_text("\n".join(f"h{i}.prog19.test" for i in range(40)), encoding="utf-8")

            batch = nova.pick_batch_programs(count=6, run_number=1, targets_dir=tdir, state_dir=sdir)
            self.assertEqual(len(batch), 6)
            self.assertEqual(len(set(batch)), 6)
            self.assertTrue("prog18" in batch or "prog19" in batch)

    def test_per_host_rate_limiter_does_not_serialize_distinct_hosts(self):
        import concurrent.futures
        import time as pytime

        limiter = nova.RateLimiter()
        with patch.object(nova, "REQ_DELAY", 0.08):
            def _hit(h: str) -> None:
                limiter.acquire(h)
                limiter.release()

            t0 = pytime.monotonic()
            with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
                list(ex.map(_hit, [f"h{i}.demo.org" for i in range(10)]))
            dt_distinct = pytime.monotonic() - t0
            self.assertLess(dt_distinct, 0.25)

            t1 = pytime.monotonic()
            for _ in range(3):
                _hit("same.demo.org")
            dt_same = pytime.monotonic() - t1
            self.assertGreaterEqual(dt_same, 0.14)

    def test_verify_stage1_budget_cap_still_runs_js_analysis(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")

            probe_rec = {
                "host": "api.demo.org",
                "url": "https://api.demo.org/",
                "http_status": 200,
                "catchall": False,
                "scripts": ["https://api.demo.org/assets/app.js"],
                "body": "<html></html>",
            }
            (ddir / "demo" / "probe.jsonl").write_text(json.dumps(probe_rec) + "\n", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")

            gl_prefix = "gl" + "pat-"
            tok = gl_prefix + "z8L2nP9qR4vW7yB1cX5mN3kJ"

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://api.demo.org/assets/app.js":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/javascript"}
                    r._nova_body = f'const k = "{tok}";'.encode("utf-8")
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"404"
                return r, None

            # Simulate VERIFY_BUDGET=0.5s with Stage 1 capped to 0.001s? Even cleaner: verify normal budget >= 0.5 runs Stage 2 even if Stage 1 checks return empty because host_stage_deadline elapsed.
            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.object(nova, "VERIFY_BUDGET", 30),
                patch.object(nova, "check_exposures", side_effect=lambda *a, **k: (_ for _ in ()).throw(AssertionError("Stage 1 should be skipped when deadline passed"))),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                # Force monotonic so Stage 1 host check sees expired host_stage_deadline while Stage 2 still runs:
                calls = {"n": 0}
                real_mono = nova.time.monotonic

                def fake_mono():
                    calls["n"] += 1
                    # First 2 calls set verify_start/deadlines at T=100; next 3 calls jump past host_stage_deadline (T=115 < verify_deadline=130)
                    return 100.0 if calls["n"] <= 1 else 115.0

                with patch.object(nova.time, "monotonic", side_effect=fake_mono):
                    nova.cmd_verify(
                        argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                    )
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-js-secret-*.md"))
                self.assertEqual(len(reports), 1)

    def test_scope_sync_preserves_focus_when_feeds_fail(self):
        import requests
        import scope_sync

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "targets"
            tdir.mkdir()
            focus_file = tdir / "_focus.txt"
            original = "# Existing Focus\nalpha\nbeta\n"
            focus_file.write_text(original, encoding="utf-8")

            with patch.object(scope_sync.requests, "get", side_effect=requests.ConnectionError("offline")):
                kept = scope_sync.sync_paid_scopes(tdir, limit=120)

            self.assertEqual(kept, ["alpha", "beta"])
            self.assertEqual(focus_file.read_text(encoding="utf-8"), original)

    def test_pick_batch_prioritizes_unscanned_fresh_programs_with_existing_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir = root / "targets", root / "state"
            tdir.mkdir()
            sdir.mkdir()
            old_progs = [f"old{i:02d}" for i in range(12)]
            fresh_progs = ["fresh_a", "fresh_b"]
            all_progs = old_progs + fresh_progs
            for p in all_progs:
                (tdir / f"{p}.txt").write_text(f"*.{p}.test\n", encoding="utf-8")
            (tdir / "_focus.txt").write_text("\n".join(all_progs) + "\n", encoding="utf-8")

            for p in old_progs:
                (sdir / f"{p}.subs.txt").write_text(f"www.{p}.test\n", encoding="utf-8")
            (sdir / "old10.queue.txt").write_text("\n".join(f"h{i}.old10.test" for i in range(60)), encoding="utf-8")
            (sdir / "old11.queue.txt").write_text("\n".join(f"h{i}.old11.test" for i in range(50)), encoding="utf-8")

            batch = nova.pick_batch_programs(count=8, run_number=1, targets_dir=tdir, state_dir=sdir)
            self.assertEqual(len(batch), 8)
            self.assertEqual(batch[:2], ["fresh_a", "fresh_b"])
            self.assertTrue("old10" in batch or "old11" in batch)

    def test_check_graphql_verifies_unauthenticated_query_leak_and_ignores_bare_introspection(self):
        schema_payload = {
            "data": {
                "__schema": {
                    "queryType": {
                        "name": "Query",
                        "fields": [
                            {
                                "name": "users",
                                "args": [],
                                "type": {"kind": "LIST", "ofType": {"kind": "OBJECT", "name": "User"}},
                            }
                        ],
                    },
                    "mutationType": {"name": "Mutation", "fields": [{"name": "updateUser"}]},
                    "types": [
                        {
                            "name": "User",
                            "kind": "OBJECT",
                            "fields": [
                                {"name": "id", "type": {"kind": "SCALAR"}},
                                {"name": "email", "type": {"kind": "SCALAR"}},
                            ],
                        }
                    ],
                }
            }
        }

        def fake_bare_only(url, method="GET", body=None, **kwargs):
            r = MagicMock()
            if "__schema" in (body or ""):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps(schema_payload).encode("utf-8")
                return r, None
            r.status_code = 200
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"errors":[{"message":"Unauthorized"}]}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_bare_only):
            self.assertIsNone(nova.check_graphql("https://api.demo.org"))

        def fake_data_leak(url, method="GET", body=None, **kwargs):
            r = MagicMock()
            if "__schema" in (body or ""):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps(schema_payload).encode("utf-8")
                return r, None
            if "users" in (body or ""):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"data":{"users":[{"id":"1","email":"ops@demo.org"}]}}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b"{}"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_data_leak):
            hit = nova.check_graphql("https://api.demo.org")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "unauth-api")
            self.assertIn("users", hit["evidence"])

    def test_robots_txt_and_expanded_exposures_detect_config_leaks(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_robots(url, **kwargs):
            r = MagicMock()
            if url == "https://api.demo.org/robots.txt":
                r.status_code = 200
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"User-agent: *\nDisallow: /internal/metrics\nDisallow: /images/\nDisallow: /api/v1/export*\n"
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_robots):
            paths = nova.extract_robots_paths("https://api.demo.org", policy)
            self.assertEqual(paths, ["/internal/metrics", "/api/v1/export"])

        def fake_generic_metrics(url, **kwargs):
            r = MagicMock()
            if url == "https://api.demo.org/metrics":
                r.status_code = 200
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"# HELP go_goroutines Number of goroutines\n# TYPE go_goroutines gauge\ngo_goroutines 42\n"
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"404"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_generic_metrics):
            self.assertEqual(nova.check_exposures("https://api.demo.org", False), [])

        def fake_metrics(url, **kwargs):
            r = MagicMock()
            if url == "https://api.demo.org/metrics":
                r.status_code = 200
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b'# HELP target_up Backend target health\ntarget_up{instance="10.0.1.5:9100"} 1\n'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"404"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_metrics):
            hits = nova.check_exposures("https://api.demo.org", False)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["url"], "https://api.demo.org/metrics")

    def test_pick_sharded_batches_produces_disjoint_load_balanced_shards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir = root / "targets", root / "state"
            tdir.mkdir()
            sdir.mkdir()
            progs = [f"p{i:03d}" for i in range(116)] + ["fresh1", "fresh2", "fresh3", "fresh4"]
            for p in progs:
                (tdir / f"{p}.txt").write_text(f"*.{p}.test\n", encoding="utf-8")
            (tdir / "_focus.txt").write_text("\n".join(progs) + "\n", encoding="utf-8")
            for p in progs[:116]:
                (sdir / f"{p}.subs.txt").write_text(f"a.{p}.test\n", encoding="utf-8")

            shards = nova.pick_sharded_batches(shards=4, per_shard=30, run_number=1, targets_dir=tdir, state_dir=sdir)
            self.assertEqual(len(shards), 4)
            flat = [p for s in shards for p in s]
            self.assertEqual(len(flat), 120)
            self.assertEqual(len(set(flat)), 120)
            for idx, fresh_p in enumerate(("fresh1", "fresh2", "fresh3", "fresh4")):
                self.assertIn(fresh_p, shards[idx])

    def test_check_takeover_accepts_fastly_500_signature(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_dns(host, resolver_url=""):
            if host == "cdn.demo.org":
                return ["dualstack.g.shared.global.fastly.net"], ["151.101.1.57"]
            return [], ["151.101.1.57"]

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.status_code = 500
            r.headers = {"Server": "Varnish"}
            r._nova_body = b"Fastly error: unknown domain: cdn.demo.org"
            return r, None

        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
        ):
            hit = nova.check_takeover("cdn.demo.org", policy)
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "takeover")
            self.assertIn("HTTP 500", hit["evidence"])

    def test_check_exposed_services_detects_elasticsearch_and_mlflow_with_canary(self):
        root_es = nova.check_exposed_services(
            "https://search.demo.org",
            "search.demo.org",
            "",
            '{"cluster_name":"prod-es","version":{"lucene_version":"9.7.0"}}',
            is_catchall=False,
            interesting=True,
        )
        self.assertEqual(len(root_es), 1)
        self.assertEqual(root_es[0]["type"], "service-exposure")
        self.assertEqual(root_es[0]["severity_hint"], "critical")

        def fake_mlflow(url, **kwargs):
            r = MagicMock()
            if url == "https://ml-internal.demo.org/api/2.0/mlflow/experiments/search":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"experiments":[{"experiment_id":"1","name":"credit-model"}]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_mlflow):
            hits = nova.check_exposed_services(
                "https://ml-internal.demo.org",
                "ml-internal.demo.org",
                "MLflow",
                "<html>MLflow</html>",
                is_catchall=False,
                interesting=True,
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "service-exposure")
            self.assertIn("MLflow", hits[0]["evidence"])

    def test_check_ns_takeover_detects_dual_doh_servfail_with_claimable_ns(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_doh_get(url, params=None, **kwargs):
            resp = MagicMock()
            name = (params or {}).get("name", "")
            rtype = (params or {}).get("type", "A")
            if name == "abandoned-zone.demo.org" and rtype == "A":
                resp.json.return_value = {"Status": 2, "Answer": []}
            elif name == "abandoned-zone.demo.org" and rtype == "NS":
                resp.json.return_value = {
                    "Status": 0,
                    "Answer": [{"type": 2, "data": "ns-101.awsdns-12.com."}],
                }
            elif name == "demo.org" and rtype == "A":
                resp.json.return_value = {"Status": 0, "Answer": [{"type": 1, "data": "93.184.216.34"}]}
            else:
                resp.json.return_value = {"Status": 3, "Answer": []}
            return resp

        with patch("nova.requests.get", side_effect=fake_doh_get):
            hit = nova.check_takeover("abandoned-zone.demo.org", policy)
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "takeover")
            self.assertIn("awsdns-12.com", hit["evidence"])

    def test_extract_inline_state_mines_next_data_beyond_25kb_html(self):
        gl_prefix = "gl" + "pat-"
        tok = gl_prefix + "v9X4kM8nQ2rT6yB1cW5zL3pD"
        padding = "<div>" + ("x" * 30_000) + "</div>"
        html = (
            f"<html><body>{padding}"
            f'<script id="__NEXT_DATA__" type="application/json">'
            f'{{"props":{{"api":"https://internal-api.demo.org/v1/export","token":"{tok}"}}}}'
            f"</script></body></html>"
        )
        extracted = js_intel.extract_inline_state(html)
        self.assertIn("internal-api.demo.org/v1/export", extracted)
        sec_hits = js_intel.scan_js_secrets(extracted, "https://app.demo.org/")
        self.assertEqual(len(sec_hits), 1)
        self.assertEqual(sec_hits[0]["type"], "js-secret")

    def test_pick_sharded_batches_scales_to_6_disjoint_shards(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir = root / "targets", root / "state"
            tdir.mkdir()
            sdir.mkdir()
            progs = [f"p{i:03d}" for i in range(204)] + [f"new{i}" for i in range(6)]
            for p in progs:
                (tdir / f"{p}.txt").write_text(f"*.{p}.test\n", encoding="utf-8")
            (tdir / "_focus.txt").write_text("\n".join(progs) + "\n", encoding="utf-8")
            for p in progs[:204]:
                (sdir / f"{p}.subs.txt").write_text(f"a.{p}.test\n", encoding="utf-8")

            shards = nova.pick_sharded_batches(shards=6, per_shard=35, run_number=1, targets_dir=tdir, state_dir=sdir)
            self.assertEqual(len(shards), 6)
            flat = [p for s in shards for p in s]
            self.assertEqual(len(flat), 210)
            self.assertEqual(len(set(flat)), 210)
            for idx in range(6):
                self.assertEqual(shards[idx][0], f"new{idx}")

    def test_verify_audits_302_redirect_interesting_hosts_for_backend_service(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            probe_rec = {
                "host": "grafana-internal.demo.org",
                "url": "https://grafana-internal.demo.org/",
                "http_status": 302,
                "redirect": "https://sso.demo.org/login",
                "catchall": False,
                "scripts": [],
                "body": "",
            }
            (ddir / "demo" / "probe.jsonl").write_text(json.dumps(probe_rec) + "\n", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://grafana-internal.demo.org/api/datasources":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'[{"id":1,"name":"prod-pg","type":"postgres","url":"10.0.1.5:5432"}]'
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"not found"
                return r, None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )
                reports = list((fdir / nova.today_str() / "demo").glob("REPORT-demo-service-exposure-*.md"))
                self.assertEqual(len(reports), 1)

    def test_ai_validator_prompt_grounds_live_evidence_and_covers_service_exposure(self):
        captured = {}

        def fake_query(prompt, max_tokens=1500, fast=False, required_key="verdict"):
            captured["prompt"] = prompt
            return {
                "verdict": "VALID",
                "confidence_score": 95,
                "rejection_reason": "",
                "title": "Unauthenticated Prometheus Targets API Exposed",
                "severity": "critical",
                "summary": "Exposed Prometheus targets endpoint.",
                "technical_analysis": "Confirmed live JSON response.",
                "steps_to_reproduce": ["1. GET /api/v1/targets"],
                "impact": "Internal service topology disclosure.",
                "remediation": "Restrict endpoint behind auth.",
            }

        cand = {
            "program": "demo",
            "type": "service-exposure",
            "url": "https://metrics.demo.org/api/v1/targets",
            "host": "metrics.demo.org",
            "severity_hint": "critical",
            "confidence": "strong",
            "evidence": "Prometheus Targets API exposed without authentication",
            "request_evidence": "GET /api/v1/targets HTTP/1.1\nHost: metrics.demo.org",
            "response_evidence": 'HTTP/1.1 200 OK\n\n{"status":"success","data":{"activeTargets":[{"scrapeUrl":"http://10.0.1.5:9090"}]}}',
        }
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
            patch("ai_brief._query_llm_providers", side_effect=fake_query),
        ):
            draft = ai_brief.validate_and_draft_report(cand)

        self.assertIsNotNone(draft)
        self.assertIn("service-exposure", captured["prompt"])
        self.assertIn("NS delegation", captured["prompt"])
        self.assertIn("pretraining memory", captured["prompt"])

    def test_diff_retroactively_audits_inline_state_and_exposed_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            (sdir / "demo.hosts.json").write_text(
                json.dumps(
                    {
                        "metrics-internal.demo.org": {
                            "url": "https://metrics-internal.demo.org/",
                            "http_status": 200,
                            "title": "Prometheus",
                            "redirect": "",
                            "scripts": [],
                            "catchall": False,
                            "interesting": True,
                            "last_checked": "2026-12-05 00:00:00 UTC",
                        }
                    }
                ),
                encoding="utf-8",
            )

            gl_prefix = "gl" + "pat-"
            tok = gl_prefix + "d3R8kM2nP9xQ4wV7yL1cZ5tB"
            padding = "<div>" + ("a" * 28_000) + "</div>"
            html_payload = (
                f"<html><head><title>Prometheus</title></head><body>{padding}"
                f'<script id="__NEXT_DATA__" type="application/json">{{"token":"{tok}"}}</script>'
                "</body></html>"
            )

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://metrics-internal.demo.org/":
                    r.status_code = 200
                    r.headers = {"Content-Type": "text/html"}
                    r._nova_body = html_payload.encode("utf-8")
                    return r, None
                if url == "https://metrics-internal.demo.org/api/v1/targets":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = b'{"status":"success","data":{"activeTargets":[{"scrapeUrl":"http://10.0.1.9:8080/metrics"}]}}'
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"404 not found"
                return r, None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_diff(argparse.Namespace(program="demo", budget=10))
                day_dir = fdir / nova.today_str() / "demo"
                sec_reports = list(day_dir.glob("REPORT-demo-js-secret-*.md"))
                svc_reports = list(day_dir.glob("REPORT-demo-service-exposure-*.md"))
                self.assertEqual(len(sec_reports), 1)
                self.assertEqual(len(svc_reports), 1)

    def test_scope_sync_defaults_to_hackerone_only_with_wildcards_and_explicit_domains(self):
        import scope_sync

        h1_data = [
            {
                "handle": "wc_prog",
                "submission_state": "open",
                "offers_bounties": True,
                "url": "https://hackerone.com/wc_prog",
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "*.wcprog.com",
                            "asset_type": "WILDCARD",
                            "eligible_for_bounty": True,
                            "eligible_for_submission": True,
                            "max_severity": "medium",
                        }
                    ],
                    "out_of_scope": [],
                },
            },
            {
                "handle": "explicit_prog",
                "submission_state": "open",
                "offers_bounties": True,
                "url": "https://hackerone.com/explicit_prog",
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "https://api.explicitprog.com",
                            "asset_type": "URL",
                            "eligible_for_bounty": True,
                            "eligible_for_submission": True,
                            "max_severity": "high",
                        }
                    ],
                    "out_of_scope": [],
                },
            },
        ]

        called_urls = []

        def fake_get(url, **kwargs):
            called_urls.append(url)
            r = MagicMock()
            r.status_code = 200
            r.json.return_value = h1_data
            return r

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "targets"
            tdir.mkdir()
            (tdir / "old_bugcrowd.txt").write_text(
                "# Auto-synced paid bounty scope (bugcrowd): https://bugcrowd.com/engagements/old\n*.oldbc.com\n",
                encoding="utf-8",
            )
            with patch.object(scope_sync.requests, "get", side_effect=fake_get):
                synced = scope_sync.sync_paid_scopes(
                    tdir, limit=50, preserve_focus=["old_bugcrowd"]
                )

            self.assertEqual(called_urls, [scope_sync.FEEDS["hackerone"]])
            self.assertNotIn("old_bugcrowd", synced)
            self.assertEqual(synced, ["wc_prog", "explicit_prog"])
            self.assertIn("=api.explicitprog.com\n", (tdir / "explicit_prog.txt").read_text(encoding="utf-8"))
            loaded = scope_guard.load_program_policy("explicit_prog", tdir)
            self.assertTrue(loaded.in_scope("api.explicitprog.com"))
            self.assertFalse(loaded.in_scope("sub.api.explicitprog.com"))

    def test_takeover_filters_asuid_lock_regional_azure_private_fastly_and_freshdesk_lb(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_fastly_private(host, resolver_url=""):
            return (["twimg.twitter.map.fastly.net"], [])

        with patch.object(nova, "dns_lookup", side_effect=fake_fastly_private):
            self.assertIsNone(nova.check_takeover("amp.demo.org", policy))

        def fake_regional_azure(host, resolver_url=""):
            return (["pipeline-iq-dev-e7e7c8cqdnhsb2bq.westeurope-01.azurewebsites.net"], [])

        with patch.object(nova, "dns_lookup", side_effect=fake_regional_azure):
            self.assertIsNone(nova.check_takeover("bizdev.demo.org", policy))

        def fake_freshdesk_lb(host, resolver_url=""):
            return (["fdus-lb70-d58.freshdesk.com"], [])

        with patch.object(nova, "dns_lookup", side_effect=fake_freshdesk_lb):
            self.assertIsNone(nova.check_takeover("support.demo.org", policy))

        def fake_asuid_locked(host, resolver_url=""):
            if host == "locked.demo.org":
                return (["locked-app.azurewebsites.net"], [])
            return ([], [])

        with (
            patch.object(nova, "dns_lookup", side_effect=fake_asuid_locked),
            patch.object(nova, "dns_lookup_record", return_value=(['"verified123"'], 0)),
        ):
            self.assertIsNone(nova.check_takeover("locked.demo.org", policy))

    def test_craft_cms_session_info_and_third_party_cdn_buckets_are_filtered(self):
        is_fp, _ = ai_brief.deterministic_fp_check(
            {
                "type": "unauth-api",
                "url": "https://www.demo.org/actions/users/session-info",
                "response_evidence": 'HTTP/1.1 200\n\n{"isGuest":true,"csrfTokenValue":"abc123"}',
            }
        )
        self.assertTrue(is_fp)

        policy = scope_guard.ProgramPolicy(program="moonpay", includes=["*.moonpay.com"])
        js_code = 'const x = "https://storage.googleapis.com/conduit-prd-apps-web-cdn/app.js";'

        def fake_gcs(url, **kwargs):
            r = MagicMock()
            r.status_code = 200
            r.headers = {"Content-Type": "application/xml"}
            r._nova_body = b"<ListBucketResult><Contents><Key>token-list.json</Key></Contents></ListBucketResult>"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_gcs):
            hits = nova.verify_cloud_assets("https://scan.moonpay.com/app.js", js_code, program="moonpay", policy=policy)
            self.assertEqual(hits, [])

    def test_exact_scope_prefix_prevents_subdomain_matching_and_skips_passive_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            tdir = tmp_path / "targets"
            sdir = tmp_path / "state"
            ddir = tmp_path / "data"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            tfile = tdir / "closed_prog.txt"
            tfile.write_text("# HackerOne closed scope\n=anfcorp.com\n", encoding="utf-8")

            status, inc_cnt, _, invalid = scope_guard.audit_target_file(tfile)
            self.assertEqual(status, "OK")
            self.assertEqual(inc_cnt, 1)
            self.assertEqual(invalid, [])

            policy = scope_guard.load_program_policy("closed_prog", tdir)
            self.assertTrue(policy.has_targets)
            self.assertEqual(policy.includes, [])
            self.assertEqual(policy.exact_includes, {"anfcorp.com"})
            self.assertTrue(policy.in_scope("anfcorp.com"))
            self.assertFalse(policy.in_scope("staging-nonmerchvendorprofile.anfcorp.com"))

            passive_called = []

            def fake_passive(root, holder):
                passive_called.append(root)
                holder.add(f"sub.{root}")

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "PASSIVE_SOURCES", [fake_passive]),
            ):
                nova.cmd_monitor(argparse.Namespace(program="closed_prog", merge_file=None))

            self.assertEqual(passive_called, [])
            subs = (sdir / "closed_prog.subs.txt").read_text(encoding="utf-8").splitlines()
            self.assertEqual(subs, ["anfcorp.com"])

    def test_fastly_active_tls_cert_filters_unknown_domain_false_positive(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_dns(host, resolver_url=""):
            if host == "cdn.demo.org":
                return (["n.sni.global.fastly.net"], ["151.101.1.91"])
            return ([], ["151.101.1.91"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.status_code = 500
            r.headers = {"Server": "Varnish", "Content-Type": "text/html"}
            r._nova_body = b"<html><body>Fastly error: unknown domain: cdn.demo.org</body></html>"
            return r, None

        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
        ):
            with patch.object(nova, "_has_active_host_tls_cert", return_value=True):
                self.assertIsNone(nova.check_takeover("cdn.demo.org", policy))
            with patch.object(nova, "_has_active_host_tls_cert", return_value=False):
                hit = nova.check_takeover("cdn.demo.org", policy)
                self.assertIsNotNone(hit)
                self.assertEqual(hit["type"], "takeover")

    def test_severity_gate_rejects_low_and_info_findings(self):
        cand = {
            "program": "demo",
            "type": "takeover",
            "url": "https://old.demo.org",
            "host": "old.demo.org",
            "severity_hint": "low",
            "confidence": "strong",
            "evidence": "Dual-DoH verified dangling CNAME",
        }
        with patch.dict("os.environ", {"NVIDIA_API_KEY": ""}):
            self.assertIsNone(ai_brief.validate_and_draft_report(dict(cand)))
            high_cand = dict(cand, severity_hint="high")
            draft = ai_brief.validate_and_draft_report(high_cand)
            self.assertIsNotNone(draft)
            self.assertEqual(draft["severity"], "high")

        with tempfile.TemporaryDirectory() as tmp:
            fdir = Path(tmp) / "findings"
            day_dir = fdir / "2026-12-08" / "demo"
            day_dir.mkdir(parents=True)
            (day_dir / "low-111.json").write_text(json.dumps({"severity_hint": "low", "type": "exposure"}), encoding="utf-8")
            (day_dir / "med-222.json").write_text(json.dumps({"severity_hint": "medium", "type": "exposure"}), encoding="utf-8")
            with patch.object(nova, "FINDINGS_DIR", fdir):
                rows = nova.collect_findings("2026-12-08")
                self.assertEqual(len(rows), 1)
                self.assertEqual(rows[0]["severity_hint"], "medium")

    def test_secret_verify_drops_revoked_and_promotes_active_without_leaking_raw_value(self):
        import secret_verify

        revoked_tok = "ghp_" + "RevokedDemo9a8b7c6d5e4f3g2h1i0j"
        active_tok = "ghp_" + "ActiveDemo1k2l3m4n5o6p7q8r9s0t"

        def fake_get(url, **kwargs):
            auth = kwargs.get("headers", {}).get("Authorization", "")
            r = MagicMock()
            if revoked_tok in auth:
                r.status_code = 401
                r.headers = {}
                return r
            r.status_code = 200
            r.headers = {"X-OAuth-Scopes": "repo, read:org"}
            r.json.return_value = {"login": "demo-svc-bot"}
            return r

        with patch.object(secret_verify.requests, "get", side_effect=fake_get):
            hits_rev = js_intel.scan_js_secrets(f'const gh = "{revoked_tok}";', "https://app.demo.org/a.js", verify_live=True)
            self.assertEqual(hits_rev, [])

            hits_act = js_intel.scan_js_secrets(f'const gh = "{active_tok}";', "https://app.demo.org/b.js", verify_live=True)
            self.assertEqual(len(hits_act), 1)
            self.assertEqual(hits_act[0]["confidence"], "verified-live")
            self.assertEqual(hits_act[0]["severity_hint"], "critical")
            self.assertIn("VERIFIED ACTIVE", hits_act[0]["evidence"])
            self.assertNotIn(active_tok, json.dumps(hits_act[0]))

    def test_nextjs_manifest_and_webpack_chunk_extraction(self):
        html = '<script>{"buildId":"rel2026abc"}</script>'
        manifest_urls, _ = js_intel.extract_manifest_and_chunk_urls(html, "https://app.demo.org/")
        self.assertIn("https://app.demo.org/_next/static/rel2026abc/_buildManifest.js", manifest_urls)

        manifest_js = 'self.__BUILD_MANIFEST={"/admin":["static/chunks/pages/admin-aa11bb22cc.js"]};'
        chunk_urls, routes = js_intel.extract_manifest_and_chunk_urls(
            manifest_js, "https://app.demo.org/_next/static/rel2026abc/_buildManifest.js"
        )
        self.assertTrue(any("admin-aa11bb22cc.js" in u for u in chunk_urls))
        self.assertIn("/admin", routes)

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url.endswith("_buildManifest.js"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/javascript"}
                r._nova_body = manifest_js.encode()
                return r, None
            if "admin-aa11bb22cc.js" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/javascript"}
                r._nova_body = b'export async function loadAdmin(){return fetch("/api/internal/export");}'
                return r, None
            if "/api/internal/export" in url and "nova-canary" not in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"users":[{"email":"admin@demo.org","role":"owner"}],"secret":"live_token_9988"}'
                return r, None
            r.status_code = 404
            r.headers = {}
            r._nova_body = b"Not Found"
            return r, None

        with tempfile.TemporaryDirectory() as tmp:
            fdir = Path(tmp) / "findings"
            sdir = Path(tmp) / "state"
            with (
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                hits = nova._fetch_and_analyze_js(
                    [("https://app.demo.org/_next/static/rel2026abc/_buildManifest.js", True)],
                    policy,
                    {},
                    run_diff=True,
                    program="demo",
                )
                self.assertTrue(any(h["type"] == "unauth-api" and "/api/internal/export" in h["url"] for h in hits))

    def test_probe_alt_ports_detects_internal_service_and_skips_closed(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_conn(addr, timeout=1.2):
            host, port = addr
            if port == 5601:
                cm = MagicMock()
                cm.__enter__ = lambda s: cm
                cm.__exit__ = lambda s, *a: None
                return cm
            raise OSError("refused")

        with patch.object(nova.socket, "create_connection", side_effect=fake_conn):
            urls = nova.probe_alt_ports("kibana.demo.org", policy)
            self.assertEqual(urls, ["http://kibana.demo.org:5601"])

        def fake_kibana_http(url, **kwargs):
            r = MagicMock()
            if url.endswith(":5601/api/status"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"version":{"number":"8.12.0"},"status":{"overall":{"level":"available"}},"statuses":[]}'
                return r, None
            r.status_code = 404
            r.headers = {}
            r._nova_body = b""
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_kibana_http):
            hits = nova.check_exposed_services("http://kibana.demo.org:5601", "kibana.demo.org", "", "kibana", False, True)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "service-exposure")
            self.assertIn("Kibana", hits[0]["evidence"])

    def test_expanded_takeover_azure_static_web_and_s3_website(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_dns(host, resolver_url=""):
            if host == "static.demo.org":
                return (["demostore.web.core.windows.net"], ["20.60.1.2"])
            return ([], ["20.60.1.2"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.status_code = 404
            r.headers = {"Content-Type": "text/html"}
            r._nova_body = b"<html><title>WebContentNotFound</title>The requested content does not exist.</html>"
            return r, None

        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
        ):
            hit = nova.check_takeover("static.demo.org", policy)
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "takeover")

    def test_scope_sync_caps_large_wildcard_programs_instead_of_dropping(self):
        import scope_sync

        many_wc = [
            {
                "asset_identifier": f"*.svc{i}.bigscope.io",
                "asset_type": "WILDCARD",
                "eligible_for_bounty": True,
                "eligible_for_submission": True,
                "max_severity": "high",
            }
            for i in range(30)
        ]
        sample = [
            {
                "handle": "big_paid_prog",
                "submission_state": "open",
                "offers_bounties": True,
                "url": "https://hackerone.com/big_paid_prog",
                "targets": {"in_scope": many_wc, "out_of_scope": []},
            }
        ]
        parsed = scope_sync._parse_hackerone(sample)
        self.assertEqual(len(parsed), 1)
        self.assertEqual(len(parsed[0]["wildcards"]), 25)

    def test_hot_surface_digest_is_isolated_from_validated_findings_and_sent_once_daily(self):
        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            tdir = tpath / "targets"
            tdir.mkdir()
            fdir = tpath / "findings"
            sdir = tpath / "state"
            ddir = tpath / "data"
            day = "2026-12-08"
            sent_texts = []

            def fake_tg_send(text, chat_id=""):
                sent_texts.append((chat_id, text))
                return True

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "TG_TOKEN", "bot-token"),
                patch.object(nova, "TG_GENERAL", "gen-chat"),
                patch.object(nova, "TG_DATA", "data-chat"),
                patch.object(nova, "tg_send_text", side_effect=fake_tg_send),
                patch.object(nova, "tg_send_report_documents", return_value=0),
                patch.object(nova, "today_str", return_value=day),
            ):
                nova._record_hot_surface("demo", new_hosts=["admin-v2.demo.org"], new_routes=["/api/v2/export"])
                self.assertEqual(nova.collect_findings(day), [])

                args = argparse.Namespace(date=day, send_telegram=True, force=False, no_ai=True)
                nova.cmd_brief(args)
                nova.cmd_brief(args)

                digest_msgs = [(cid, txt) for cid, txt in sent_texts if cid == "data-chat"]
                gen_msgs = [(cid, txt) for cid, txt in sent_texts if cid == "gen-chat"]
                self.assertEqual(len(gen_msgs), 0)
                self.assertEqual(len(digest_msgs), 1)
                self.assertIn("admin-v2.demo.org", digest_msgs[0][1])
                self.assertIn("/api/v2/export", digest_msgs[0][1])

    def test_unauth_api_filters_public_guest_jwt_and_public_user_profiles(self):
        import base64

        def _make_jwt(claims: dict) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
            pl = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            return f"{hdr}.{pl}.sigdemo12345"

        guest_jwt = _make_jwt({"scope": ["foodstorm-public"], "client_id": "foodstorm.public", "sub": "anon-1"})
        admin_jwt = _make_jwt({"scope": ["admin:write"], "client_id": "internal-ops", "sub": "ops-admin"})

        guest_payload = json.dumps({"AccessToken": guest_jwt, "ExpiresIn": 3600})
        admin_payload = json.dumps({"AccessToken": admin_jwt, "ExpiresIn": 3600})
        public_profiles = json.dumps({
            "data": {
                "users": [
                    {"id": 101, "unique_name": "alice_pub", "name": "Alice", "icon": {"url": "https://img/a.jpg"}}
                ]
            }
        })
        real_users_pii = json.dumps({
            "users": [{"id": 1, "email": "ceo@demo.org", "role": "owner"}]
        })

        fp_jwt, _ = ai_brief.deterministic_fp_check({"type": "unauth-api", "url": "https://a.demo.org/oauth/authenticate", "response_evidence": guest_payload})
        self.assertTrue(fp_jwt)
        fp_adm_jwt, _ = ai_brief.deterministic_fp_check({"type": "unauth-api", "url": "https://a.demo.org/oauth/authenticate", "response_evidence": admin_payload})
        self.assertFalse(fp_adm_jwt)
        fp_prof, _ = ai_brief.deterministic_fp_check({"type": "unauth-api", "url": "https://a.demo.org/api/tags/users/1", "response_evidence": public_profiles})
        self.assertTrue(fp_prof)
        fp_real, _ = ai_brief.deterministic_fp_check({"type": "unauth-api", "url": "https://a.demo.org/api/v1/users", "response_evidence": real_users_pii})
        self.assertFalse(fp_real)

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.headers = {"Content-Type": "application/json"}
            if "nova-canary" in url:
                r.status_code = 404
                r._nova_body = b"Not Found"
                return r, None
            if url.endswith("/oauth/guest"):
                r.status_code = 200
                r._nova_body = guest_payload.encode()
                return r, None
            if url.endswith("/api/tags/users/1"):
                r.status_code = 200
                r._nova_body = public_profiles.encode()
                return r, None
            if url.endswith("/api/v1/users"):
                r.status_code = 200
                r._nova_body = real_users_pii.encode()
                return r, None
            r.status_code = 404
            r._nova_body = b""
            return r, None

        with (
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.object(nova, "ai_classify_json_response", return_value=(True, "JWT token")),
        ):
            self.assertEqual(nova.verify_extracted_routes("https://api.demo.org/app.js", ["/oauth/guest"], policy), [])
            self.assertEqual(nova.verify_extracted_routes("https://api.demo.org/app.js", ["/api/tags/users/1"], policy), [])
            hits = nova.verify_extracted_routes("https://api.demo.org/app.js", ["/api/v1/users"], policy)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "unauth-api")

    def test_twitter_public_web_client_bearer_token_is_filtered(self):
        fake_bearer = ("A" * 24) + "DemoWebClient987654321"
        js_chunk = (
            f'new Headers({{Authorization:"Bearer {fake_bearer}",Accept:"application/json"}}); '
            + ("x" * 200)
            + ' fetch("/1.1/guest/activate.json",{method:"POST"});'
        )
        self.assertTrue(
            js_intel.is_public_client_key(
                "Twitter Bearer Token",
                fake_bearer,
                "https://ton.twimg.com/xcms/releases/1/_next/static/chunks/a.js",
            )
        )
        self.assertTrue(
            js_intel.is_public_client_key(
                "Twitter Bearer Token",
                fake_bearer,
                js_chunk,
            )
        )
        self.assertIsNone(
            nova._build_ai_secret_finding(
                "https://ton.twimg.com/xcms/releases/1/_next/static/chunks/a.js",
                js_chunk,
                "Twitter Bearer Token",
                fake_bearer,
            )
        )
        is_fp, _ = ai_brief.deterministic_fp_check(
            {
                "type": "js-secret",
                "url": "https://ton.twimg.com/xcms/releases/1/_next/static/chunks/a.js",
                "evidence": "Twitter Bearer Token (AI-hunter): AAAAA...4321",
                "response_evidence": 'HTTP/1.1 200 OK\n\nnew Headers({Authorization:"Bearer AAAAA...4321"})',
            }
        )
        self.assertTrue(is_fp)

    def test_v41_strict_ai_secret_gate_and_live_only_hot_surface(self):
        generic_tok = "RandomFrontendHeader9876543210XyZ"
        self.assertIsNone(
            nova._build_ai_secret_finding(
                "https://app.demo.org/main.js",
                f'const hdr = "Bearer {generic_tok}";',
                "Bearer Token",
                generic_tok,
            )
        )
        db_dsn = "postgres://svc_admin:Str0ngPass9981!@db.internal.demo:5432/prod"
        with patch.object(nova, "verify_credential_status", return_value=("unverified", "")):
            hit_db = nova._build_ai_secret_finding(
                "https://app.demo.org/main.js",
                f'const dsn = "{db_dsn}";',
                "Database URI",
                db_dsn,
            )
            self.assertIsNotNone(hit_db)
            self.assertEqual(hit_db["type"], "js-secret")

        with patch.object(nova, "verify_credential_status", return_value=("active", "API 200 OK")):
            hit_live = nova._build_ai_secret_finding(
                "https://app.demo.org/main.js",
                f'const tok = "{generic_tok}";',
                "Custom Backend Token",
                generic_tok,
            )
            self.assertIsNotNone(hit_live)
            self.assertEqual(hit_live["confidence"], "verified-live")

        with tempfile.TemporaryDirectory() as tmp:
            tpath = Path(tmp)
            tdir, sdir, ddir, fdir = tpath / "targets", tpath / "state", tpath / "data", tpath / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")

            def fake_passive(root, holder):
                holder.add("dead-admin.demo.org")
                holder.add("admin.demo.org")
                holder.add("spa-dev.demo.org")

            def fake_probe_host(host, policy, deadline=None):
                if host == "dead-admin.demo.org":
                    return {"host": host, "status": "dead-dns", "url": None, "ips": []}
                if host == "spa-dev.demo.org":
                    return {"host": host, "url": f"https://{host}/", "http_status": 200, "title": "SPA", "catchall": True, "scripts": []}
                return {"host": host, "url": f"https://{host}/", "http_status": 200, "title": "Ops Admin Portal", "catchall": False, "scripts": []}

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", [fake_passive]),
                patch.object(nova, "probe_host", side_effect=fake_probe_host),
            ):
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                hs_file = fdir / nova.today_str() / "_hot_surface" / "demo.json"
                self.assertFalse(hs_file.exists())

                nova.cmd_probe(argparse.Namespace(program="demo", batch_file=None))
                self.assertTrue(hs_file.exists())
                hs_data = json.loads(hs_file.read_text(encoding="utf-8"))
                self.assertEqual(hs_data["hosts"], ["https://admin.demo.org/ [200 | Ops Admin Portal]"])

    def test_unauth_api_filters_vault_sys_health_and_generic_health_endpoints(self):
        vault_health = json.dumps({
            "initialized": True,
            "sealed": False,
            "standby": False,
            "version": "1.20.0",
            "cluster_name": "infra-vault-production",
            "cluster_id": "94bfd3fa-a2dc-eb0d-21ab-5a1306563fb7",
        })
        generic_health = json.dumps({"status": "ok", "version": "2.4.1", "internal_ip": "10.0.1.5"})
        real_healthcare_pii = json.dumps({
            "patients": [{"id": 1, "email": "patient1@demo.org", "phone": "555-0199"}]
        })

        fp_vault, _ = ai_brief.deterministic_fp_check({
            "type": "unauth-api",
            "url": "https://secrets.demo.org/v1/sys/health",
            "response_evidence": vault_health,
        })
        self.assertTrue(fp_vault)
        fp_hz, _ = ai_brief.deterministic_fp_check({
            "type": "unauth-api",
            "url": "https://api.demo.org/api/healthz",
            "response_evidence": generic_health,
        })
        self.assertTrue(fp_hz)
        fp_real, _ = ai_brief.deterministic_fp_check({
            "type": "unauth-api",
            "url": "https://api.demo.org/api/v1/healthcare/patients",
            "response_evidence": real_healthcare_pii,
        })
        self.assertFalse(fp_real)

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.headers = {"Content-Type": "application/json"}
            if "nova-canary" in url:
                r.status_code = 404
                r._nova_body = b"Not Found"
                return r, None
            if url.endswith("/v1/sys/health"):
                r.status_code = 200
                r._nova_body = vault_health.encode()
                return r, None
            if url.endswith("/api/healthz"):
                r.status_code = 200
                r._nova_body = generic_health.encode()
                return r, None
            if url.endswith("/api/v1/healthcare/patients"):
                r.status_code = 200
                r._nova_body = real_healthcare_pii.encode()
                return r, None
            r.status_code = 404
            r._nova_body = b""
            return r, None

        with (
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.object(nova, "ai_classify_json_response", return_value=(True, "cluster metadata")),
        ):
            self.assertEqual(nova.verify_extracted_routes("https://secrets.demo.org/app.js", ["/v1/sys/health"], policy), [])
            self.assertEqual(nova.verify_extracted_routes("https://api.demo.org/app.js", ["/api/healthz"], policy), [])
            hits = nova.verify_extracted_routes("https://api.demo.org/app.js", ["/api/v1/healthcare/patients"], policy)
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["type"], "unauth-api")

    def test_probe_alt_ports_batch_runs_concurrently_and_caps_three_ports(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        class _DummyConn:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

        open_ports = {8080, 8443, 8000, 9090, 3000}

        def fake_create_connection(addr, timeout=None):
            host, port = addr
            if host == "grafana.demo.org" and port in open_ports:
                return _DummyConn()
            raise OSError("closed")

        with patch.object(nova.socket, "create_connection", side_effect=fake_create_connection):
            out = nova.probe_alt_ports_batch(
                ["grafana.demo.org", "empty.demo.org", "evil.outside.org", "grafana.demo.org"],
                policy,
            )

        self.assertEqual(
            out,
            {
                "grafana.demo.org": [
                    "http://grafana.demo.org:8080",
                    "https://grafana.demo.org:8443",
                    "http://grafana.demo.org:8000",
                ]
            },
        )

    def test_diff_retroactively_audits_unaudited_hosts_and_marks_v42_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            initial_hosts = {
                "audited.demo.org": {
                    "url": "https://audited.demo.org/",
                    "http_status": 200,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "interesting": True,
                    "last_checked": "2026-01-01T00:00:00Z",
                    "v42_audited": True,
                },
                "legacy-api.demo.org": {
                    "url": "https://legacy-api.demo.org/",
                    "http_status": 200,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "interesting": True,
                    "last_checked": "2026-01-02T00:00:00Z",
                },
            }
            (sdir / "demo.hosts.json").write_text(json.dumps(initial_hosts), encoding="utf-8")

            def fake_probe_host(host, policy, deadline=None):
                return {
                    "host": host,
                    "url": f"https://{host}/",
                    "http_status": 200,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "body": "",
                    "inline_state": "",
                }

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "probe_host", side_effect=fake_probe_host),
                patch.object(nova, "check_exposures", return_value=[]) as m_exp,
                patch.object(nova, "check_exposed_services", return_value=[]) as m_svc,
                patch.object(nova, "check_openapi_routes", return_value=[]) as m_api,
                patch.object(nova, "check_graphql", return_value=None) as m_gql,
                patch.object(nova, "probe_alt_ports_batch", return_value={"legacy-api.demo.org": ["http://legacy-api.demo.org:9090"]}) as m_alt,
            ):
                nova.cmd_diff(argparse.Namespace(program="demo", budget=1))

            self.assertEqual([c.args[0] for c in m_exp.call_args_list], ["https://legacy-api.demo.org", "http://legacy-api.demo.org:9090"])
            self.assertEqual([c.args[0] for c in m_api.call_args_list], ["https://legacy-api.demo.org", "http://legacy-api.demo.org:9090"])
            m_gql.assert_called_once_with("https://legacy-api.demo.org", program="demo")
            self.assertEqual(len(m_svc.call_args_list), 2)
            m_alt.assert_called_once()
            self.assertEqual(m_alt.call_args.args[0], ["legacy-api.demo.org"])

            saved_hosts = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_hosts["legacy-api.demo.org"].get("v42_audited"))
            self.assertTrue(saved_hosts["audited.demo.org"].get("v42_audited"))

    def test_scope_sync_records_new_scopes_manifest_and_priority_scheduling(self):
        import scope_sync

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir = root / "targets"
            sdir = root / "state"
            tdir.mkdir()
            sdir.mkdir()

            existing_items = []
            for i in range(10):
                slug = f"prog_{i:02d}"
                domain = f"prog{i:02d}.org"
                (tdir / f"{slug}.txt").write_text(
                    f"# Auto-synced paid bounty scope (hackerone): https://hackerone.com/{slug}\n*.{domain}\n",
                    encoding="utf-8",
                )
                (sdir / f"{slug}.hosts.json").write_text("{}", encoding="utf-8")
                existing_items.append(
                    {
                        "handle": slug,
                        "url": f"https://hackerone.com/{slug}",
                        "submission_state": "open",
                        "offers_bounties": True,
                        "response_efficiency_percentage": 90,
                        "targets": {
                            "in_scope": [
                                {
                                    "asset_identifier": f"*.newcloud.{domain}" if i == 5 else f"*.{domain}",
                                    "asset_type": "WILDCARD",
                                    "eligible_for_submission": True,
                                    "eligible_for_bounty": True,
                                    "max_severity": "critical",
                                },
                                *(
                                    [
                                        {
                                            "asset_identifier": f"*.{domain}",
                                            "asset_type": "WILDCARD",
                                            "eligible_for_submission": True,
                                            "eligible_for_bounty": True,
                                            "max_severity": "critical",
                                        }
                                    ]
                                    if i == 5
                                    else []
                                ),
                            ],
                            "out_of_scope": [],
                        },
                    }
                )
            existing_items.append(
                {
                    "handle": "freshco",
                    "url": "https://hackerone.com/freshco",
                    "submission_state": "open",
                    "offers_bounties": True,
                    "response_efficiency_percentage": 95,
                    "targets": {
                        "in_scope": [
                            {
                                "asset_identifier": "*.freshco.com",
                                "asset_type": "WILDCARD",
                                "eligible_for_submission": True,
                                "eligible_for_bounty": True,
                                "max_severity": "critical",
                            }
                        ],
                        "out_of_scope": [],
                    },
                }
            )
            (tdir / "_focus.txt").write_text(
                "\n".join(f"prog_{i:02d}" for i in range(10)) + "\n", encoding="utf-8"
            )

            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = existing_items

            with patch.object(scope_sync.requests, "get", return_value=resp):
                synced = scope_sync.sync_paid_scopes(tdir, limit=20, platforms=("hackerone",))

            self.assertIn("freshco", synced)
            manifest = json.loads((tdir / "_new_scopes.json").read_text(encoding="utf-8"))
            progs = manifest["programs"]
            self.assertIn("prog_05", progs)
            self.assertEqual(progs["prog_05"]["assets"], ["*.newcloud.prog05.org"])
            self.assertIn("freshco", progs)
            self.assertEqual(progs["freshco"]["assets"], ["*.freshco.com"])
            self.assertNotIn("prog_00", progs)

            batch = nova.pick_batch_programs(count=6, run_number=3, targets_dir=tdir, state_dir=sdir)
            self.assertEqual(set(batch[:2]), {"freshco", "prog_05"})

    def test_monitor_forces_passive_refresh_when_scope_hash_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")

            calls: list[str] = []

            def fake_passive(root_dom, holder):
                calls.append(root_dom)
                holder.add(f"sub.{root_dom}")

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", [fake_passive]),
                patch.object(nova, "today_str", return_value="2026-12-12"),
            ):
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(calls, ["demo.org"])
                hs1 = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
                self.assertEqual(hs1["_last_passive_date"], "2026-12-12")
                first_hash = hs1["_last_scope_hash"]
                self.assertTrue(first_hash)

                # Adding a new wildcard must bypass the same-day passive cache.
                (tdir / "demo.txt").write_text("*.demo.org\n*.newapp.demo.org\n", encoding="utf-8")
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(calls, ["demo.org", "demo.org", "newapp.demo.org"])
                hs2 = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
                self.assertNotEqual(hs2["_last_scope_hash"], first_hash)
                known = (sdir / "demo.subs.txt").read_text(encoding="utf-8")
                self.assertIn("sub.newapp.demo.org", known)

                # Unchanged scope on the same day must respect passive cache.
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(len(calls), 3)

    def test_hot_surface_digest_ranks_new_scopes_and_high_signal_surfaces_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, fdir = root / "targets", root / "findings"
            tdir.mkdir()
            fdir.mkdir()
            day = "2026-12-12"
            (tdir / "_new_scopes.json").write_text(
                json.dumps(
                    {
                        "updated_at": 1797000000,
                        "programs": {
                            "zeta_new": {
                                "added_at": 1797000000,
                                "date": day,
                                "assets": ["*.zeta.io"],
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "today_str", return_value=day),
            ):
                nova._record_hot_surface("aaa_generic", new_hosts=["cdn1.aaa.org"], new_routes=["/assets/main.js"])
                nova._record_hot_surface("mid_admin", new_hosts=["admin-api.mid.org"], new_routes=["/api/v1/users/{id}"])
                digest = nova.build_hot_surface_digest(day)

            self.assertIn("NOVA v5.4 LIVE HOT-SURFACE DIGEST", digest)
            self.assertIn("NEW-SCOPE: *.zeta.io", digest)
            rows = [ln for ln in digest.splitlines() if ln.startswith("- ")]
            self.assertEqual(len(rows), 3)
            self.assertTrue(rows[0].startswith("- zeta_new ->"))
            self.assertTrue(rows[1].startswith("- mid_admin ->"))
            self.assertTrue(rows[2].startswith("- aaa_generic ->"))

    def test_github_pages_takeover_filters_domain_verification_lock_and_private_pages_tls(self):
        policy = scope_guard.ProgramPolicy(program="playtika", includes=["*.playticorp.com"])

        def fake_dns(host, resolver_url=""):
            if host == "it-services.playticorp.com":
                return ["playtika-sandbox.github.io"], ["185.199.108.153"]
            return [], ["185.199.108.153"]

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.status_code = 404
            r.headers = {"Server": "GitHub.com"}
            r._nova_body = b"<title>Site not found</title>There isn't a GitHub Pages site here."
            return r, None

        def fake_txt_locked(name, rtype, endpoint):
            if rtype == "TXT" and name == "_github-pages-challenge-playtika-sandbox.playticorp.com":
                return ["f6953f1db02c5b4a1351bb9d8eaae0"], 0
            return [], 3

        # Case A: Domain verification TXT lock blocks takeover -> None
        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.object(nova, "dns_lookup_record", side_effect=fake_txt_locked),
            patch.object(nova, "_has_active_host_tls_cert", return_value=False),
        ):
            self.assertIsNone(nova.check_takeover("it-services.playticorp.com", policy))

        # Case B: No TXT lock, but active TLS cert matching host (Enterprise Private Pages) -> None
        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.object(nova, "dns_lookup_record", return_value=([], 3)),
            patch.object(nova, "_has_active_host_tls_cert", return_value=True),
        ):
            self.assertIsNone(nova.check_takeover("it-services.playticorp.com", policy))

        # Case C: No TXT lock AND no active host-matching TLS cert -> valid high takeover
        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns),
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.object(nova, "dns_lookup_record", return_value=([], 3)),
            patch.object(nova, "_has_active_host_tls_cert", return_value=False),
        ):
            hit = nova.check_takeover("it-services.playticorp.com", policy)
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "takeover")
            self.assertEqual(hit["severity_hint"], "high")

    def test_takeover_body_signatures_enforce_provider_binding_and_vercel_txt_lock(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_dns_shopify(host, resolver_url=""):
            if host == "shop.demo.org":
                return ["mystore.myshopify.com"], ["23.227.38.65"]
            return [], ["23.227.38.65"]

        def fake_http_generic_404(url, **kwargs):
            r = MagicMock()
            r.status_code = 404
            r.headers = {"Server": "cloudflare"}
            r._nova_body = b"project not found - Repository not found"
            return r, None

        # Case A: Shopify CNAME with GitLab/Surge signature body must NOT cross-match
        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns_shopify),
            patch.object(nova, "http_get", side_effect=fake_http_generic_404),
            patch.object(nova, "_has_active_host_tls_cert", return_value=False),
        ):
            self.assertIsNone(nova.check_takeover("shop.demo.org", policy))

        def fake_dns_vercel(host, resolver_url=""):
            if host == "app.demo.org":
                return ["old-preview.vercel.app"], ["76.76.21.21"]
            return [], ["76.76.21.21"]

        def fake_http_vercel(url, **kwargs):
            r = MagicMock()
            r.status_code = 404
            r.headers = {"Server": "Vercel"}
            r._nova_body = b"404: NOT_FOUND Code: DEPLOYMENT_NOT_FOUND"
            return r, None

        def fake_vercel_txt(name, rtype, endpoint):
            if rtype == "TXT" and name == "_vercel.demo.org":
                return ["vc-domain-verify=app.demo.org,abc123"], 0
            return [], 3

        # Case B: Vercel CNAME locked via _vercel.demo.org TXT -> None
        with (
            patch.object(nova, "dns_lookup", side_effect=fake_dns_vercel),
            patch.object(nova, "http_get", side_effect=fake_http_vercel),
            patch.object(nova, "dns_lookup_record", side_effect=fake_vercel_txt),
            patch.object(nova, "_has_active_host_tls_cert", return_value=False),
        ):
            self.assertIsNone(nova.check_takeover("app.demo.org", policy))

    def test_pixel_auth_and_identityless_telemetry_jwt_are_filtered(self):
        import base64
        import scope_sync

        def _make_jwt(claims: dict) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
            pl = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
            return f"{hdr}.{pl}.sigdemo12345"

        telemetry_jwt = _make_jwt({"deployment": "pentest", "tenant": "knox~default", "iat": 1797128053, "exp": 1797142453})
        real_admin_jwt = _make_jwt({"sub": "user-123", "email": "admin@demo.org", "role": "admin"})

        fp_pixel, _ = ai_brief.deterministic_fp_check(
            {
                "type": "unauth-api",
                "url": "https://knox.beta.blendlabs.com/api/users/self/pixel-auth",
                "response_evidence": json.dumps({"webToken": telemetry_jwt}),
            }
        )
        self.assertTrue(fp_pixel)

        fp_anon_jwt, _ = ai_brief.deterministic_fp_check(
            {
                "type": "unauth-api",
                "url": "https://api.demo.org/api/token",
                "response_evidence": json.dumps({"webToken": telemetry_jwt}),
            }
        )
        self.assertTrue(fp_anon_jwt)

        fp_real_jwt, _ = ai_brief.deterministic_fp_check(
            {
                "type": "unauth-api",
                "url": "https://api.demo.org/api/v1/admin/session",
                "response_evidence": json.dumps({"webToken": real_admin_jwt}),
            }
        )
        self.assertFalse(fp_real_jwt)

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])
        with patch.object(nova, "http_get") as m_http:
            hits = nova.verify_extracted_routes("https://api.demo.org/app.js", ["/api/users/self/pixel-auth"], policy)
            self.assertEqual(hits, [])
            m_http.assert_not_called()

        parsed = scope_sync._parse_hackerone(
            [
                {
                    "handle": "blend-labs",
                    "url": "https://hackerone.com/blend-labs",
                    "submission_state": "open",
                    "offers_bounties": True,
                    "targets": {
                        "in_scope": [
                            {
                                "asset_identifier": "knox.beta.blendlabs.com",
                                "asset_type": "URL",
                                "eligible_for_submission": True,
                                "eligible_for_bounty": True,
                                "max_severity": "critical",
                            }
                        ],
                        "out_of_scope": [],
                    },
                }
            ]
        )
        self.assertEqual(parsed, [])

    def test_public_blockchain_mirror_node_and_crypto_token_tickers_are_filtered(self):
        hedera_url = (
            "https://hedera.a.exodus.io/api/v1/accounts/"
            "?account.publickey=302a300506032b65700321007cc0c6ab09ed6e2b45c5bf7f1824a02886032800877042d7cc91a72cdeade27c"
        )
        hedera_body = json.dumps(
            {
                "accounts": [
                    {
                        "account": "0.0.4956037",
                        "balance": {"balance": 0, "tokens": []},
                        "evm_address": "0x00000000000000000000000000000000004b9f85",
                        "ethereum_nonce": 0,
                        "key": {"_type": "ED25519", "key": "7cc0c6ab09ed6e2b45c5bf7f1824a02886032800877042d7cc91a72cdeade27c"},
                        "staked_node_id": None,
                        "auto_renew_period": 7776000,
                    }
                ]
            }
        )
        fp_hedera, _ = ai_brief.deterministic_fp_check(
            {"type": "unauth-api", "url": hedera_url, "response_evidence": f"HTTP/1.1 200\n\n{hedera_body}"}
        )
        self.assertTrue(fp_hedera)

        policy = scope_guard.ProgramPolicy(program="exodus", includes=["*.a.exodus.io"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            r.headers = {"Content-Type": "application/json"}
            if "nova-canary" in url:
                r.status_code = 404
                r._nova_body = b"Not Found"
                return r, None
            r.status_code = 200
            r._nova_body = hedera_body.encode()
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_http):
            hits = nova.verify_extracted_routes(
                "https://hedera.a.exodus.io/api/v1/assets",
                ["/api/v1/accounts/0.0.4956037"],
                policy,
                allow_ai_inspect=False,
            )
            self.assertEqual(hits, [])

        self.assertFalse(
            nova._has_real_sensitive_json_data(
                json.dumps(
                    {
                        "token": "USDC",
                        "contract": "0x00000000000000000000000000000000004b9f85",
                        "balance": 250,
                    }
                )
            )
        )
        self.assertTrue(
            nova._has_real_sensitive_json_data(json.dumps({"email": "user@demo.org", "balance": 1450.25}))
        )

    def test_adversarial_two_pass_skeptic_rejects_speculative_unauth_api_and_approves_proven_leak(self):
        cand = {
            "program": "demo",
            "type": "unauth-api",
            "url": "https://api.demo.org/api/v1/customers",
            "host": "api.demo.org",
            "severity_hint": "high",
            "confidence": "strong",
            "evidence": "Unauthenticated 200 OK JSON on /api/v1/customers",
            "request_evidence": "GET /api/v1/customers HTTP/1.1",
            "response_evidence": 'HTTP/1.1 200\n\n{"users":[{"id":1,"email":"alice@demo.org"}]}',
        }
        pass1_valid_91 = {
            "public_by_design_check": "private off-chain customer emails exposed",
            "proven_without_speculation": True,
            "verdict": "VALID",
            "confidence_score": 91,
            "rejection_reason": "",
            "title": "Unauthenticated Customer Email Exposure",
            "severity": "high",
            "summary": "Exposed customer records.",
            "technical_analysis": "Live HTTP 200 returns emails.",
            "steps_to_reproduce": ["1. GET /api/v1/customers"],
            "impact": "PII exposure.",
            "remediation": "Require authentication.",
        }
        pass2_reject = {
            "is_public_by_design": False,
            "relies_on_unproven_speculation": True,
            "accept_for_bounty": False,
            "triager_confidence": 93,
            "na_reason": "Speculative impact beyond exposed evidence",
        }
        pass2_accept = {
            "is_public_by_design": False,
            "relies_on_unproven_speculation": False,
            "accept_for_bounty": True,
            "triager_confidence": 92,
            "na_reason": "",
        }

        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
            patch("ai_brief._query_llm_providers", side_effect=[pass1_valid_91, pass2_reject]) as m_rej,
        ):
            c1 = dict(cand)
            self.assertIsNone(ai_brief.validate_and_draft_report(c1))
            self.assertIn("Skeptic Triager rejected", c1.get("_rejection_reason", ""))
            self.assertEqual(m_rej.call_count, 2)

        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
            patch("ai_brief._query_llm_providers", side_effect=[pass1_valid_91, pass2_accept]) as m_ok,
        ):
            c2 = dict(cand)
            draft = ai_brief.validate_and_draft_report(c2)
            self.assertIsNotNone(draft)
            self.assertEqual(draft["confidence_score"], 91)
            self.assertEqual(m_ok.call_count, 2)

        pass1_low_78 = dict(pass1_valid_91, confidence_score=78)
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
            patch("ai_brief._query_llm_providers", return_value=pass1_low_78) as m_low,
        ):
            c3 = dict(cand)
            self.assertIsNone(ai_brief.validate_and_draft_report(c3))
            self.assertEqual(m_low.call_count, 1)

    def test_wordpress_users_and_oidc_well_known_endpoints_are_filtered(self):
        for url, body in (
            ("https://blog.demo.org/.well-known/openid-configuration", '{"issuer":"https://blog.demo.org","jwks_uri":"https://blog.demo.org/.well-known/jwks.json"}'),
            ("https://auth.demo.org/.well-known/jwks.json", '{"keys":[{"kty":"RSA","kid":"k1","use":"sig"}]}'),
            ("https://www.demo.org/wp-json/wp/v2/users", '[{"id":1,"name":"Editorial","slug":"editorial","avatar_urls":{}}]'),
        ):
            fp, _ = ai_brief.deterministic_fp_check(
                {"type": "unauth-api", "url": url, "response_evidence": f"HTTP/1.1 200\n\n{body}"}
            )
            self.assertTrue(fp, f"Expected FP filter on {url}")

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])
        with patch.object(nova, "http_get") as m_http:
            hits = nova.verify_extracted_routes(
                "https://www.demo.org/app.js",
                ["/.well-known/openid-configuration", "/.well-known/jwks.json", "/wp-json/wp/v2/users"],
                policy,
            )
            self.assertEqual(hits, [])
            m_http.assert_not_called()

    def test_first_party_sourcemap_decompiler_strips_node_modules_and_extracts_internal_assets(self):
        sm_payload = json.dumps(
            {
                "version": 3,
                "sources": [
                    "webpack:///node_modules/vendor/index.js",
                    "webpack:///src/api/internalClient.ts",
                ],
                "sourcesContent": [
                    'const vendorNoise = "https://vendor.example.com"; const bad = "/api/v1/widget";',
                    'const host = "https://internal-billing.demo.org"; export const getBills = () => fetch("/api/v2/billing/export");',
                ],
                "mappings": "AAAA",
            }
        )
        decompiled = js_intel.extract_first_party_sourcemap_code(sm_payload)
        self.assertNotIn("vendorNoise", decompiled)
        self.assertIn("src/api/internalClient.ts", decompiled)
        self.assertIn("internal-billing.demo.org", decompiled)

        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://app.demo.org/app.js":
                r.status_code = 200
                r.headers = {"Content-Type": "application/javascript"}
                r._nova_body = b'console.log("app");\n//# sourceMappingURL=app.js.map'
                return r, None
            if url == "https://app.demo.org/app.js.map":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = sm_payload.encode()
                return r, None
            if url == "https://app.demo.org/api/v2/billing/export":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"invoices":[{"email":"finance@demo.org","total":9000}]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"error":"not found"}'
            return r, None

        found_subs: set[str] = set()
        js_state: dict = {}
        with (
            patch.object(nova, "http_get", side_effect=fake_http),
            patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
        ):
            hits = nova._fetch_and_analyze_js(
                [("https://app.demo.org/app.js", True)],
                policy,
                js_state,
                run_diff=True,
                program="demo",
                out_subs=found_subs,
            )

        self.assertIn("internal-billing.demo.org", found_subs)
        unauth_urls = [h["url"] for h in hits if h["type"] == "unauth-api"]
        self.assertIn("https://app.demo.org/api/v2/billing/export", unauth_urls)

    def test_supabase_service_role_jwt_detected_while_anon_jwt_ignored(self):
        import base64

        def _make_supa_jwt(role: str) -> str:
            hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
            pl = base64.urlsafe_b64encode(
                json.dumps({"iss": "supabase", "ref": "abcdefghijklmnop", "role": role, "iat": 1700000000}).encode()
            ).decode().rstrip("=")
            return f"{hdr}.{pl}.sigsupabase1234567890"

        anon_jwt = _make_supa_jwt("anon")
        srv_jwt = _make_supa_jwt("service_role")

        self.assertEqual(js_intel.scan_js_secrets(f'const k = "{anon_jwt}";', "https://app.demo.org/main.js"), [])
        hits = js_intel.scan_js_secrets(f'const k = "{srv_jwt}";', "https://app.demo.org/main.js")
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["type"], "js-secret")
        self.assertEqual(hits[0]["severity_hint"], "critical")
        self.assertIn("Supabase service_role JWT", hits[0]["evidence"])

    def test_cors_detects_prefix_regex_bypass_and_metabase_setup_token_probe(self):
        def fake_cors_prefix(url, extra_headers=None, **kwargs):
            origin = (extra_headers or {}).get("Origin", "")
            r = MagicMock()
            if origin == "https://api.demo.org.nova-cors.example":
                r.status_code = 200
                r.headers = {
                    "Content-Type": "application/json",
                    "Access-Control-Allow-Origin": origin,
                    "Access-Control-Allow-Credentials": "true",
                    "Vary": "Origin",
                }
                r._nova_body = b'{"email":"alice@demo.org","account_id":"acc-12345"}'
                return r, None
            r.status_code = 403
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"error":"forbidden"}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_cors_prefix):
            hit = nova.check_cors("https://api.demo.org/v1/account")
            self.assertIsNotNone(hit)
            self.assertEqual(hit["type"], "cors")
            self.assertIn("https://api.demo.org.nova-cors.example", hit["evidence"])

        def fake_cors_html(url, extra_headers=None, **kwargs):
            origin = (extra_headers or {}).get("Origin", "")
            r = MagicMock()
            r.status_code = 200
            r.headers = {
                "Content-Type": "text/html; charset=utf-8",
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
            r._nova_body = b'<html><body>{"email":"noise"}</body></html>'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_cors_html):
            self.assertIsNone(nova.check_cors("https://www.demo.org/"))

        def fake_metabase_open(url, **kwargs):
            r = MagicMock()
            if url.endswith("/api/session/properties"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"setup-token":"a1b2c3d4-e5f6-4789-9012-abcdef123456","version":{"tag":"v0.50.1"}}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_metabase_open):
            mb_hits = nova.check_exposed_services(
                "https://bi.demo.org", "bi.demo.org", "Metabase", "<html>Metabase</html>", False, True
            )
            self.assertEqual(len(mb_hits), 1)
            self.assertEqual(mb_hits[0]["type"], "service-exposure")
            self.assertIn("Metabase", mb_hits[0]["evidence"])

        def fake_metabase_configured(url, **kwargs):
            r = MagicMock()
            if url.endswith("/api/session/properties"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"setup-token":null,"version":{"tag":"v0.50.1"}}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_metabase_configured):
            self.assertEqual(
                nova.check_exposed_services(
                    "https://bi.demo.org", "bi.demo.org", "Metabase", "<html>Metabase</html>", False, True
                ),
                [],
            )

    def test_rolling_backlog_seeder_unlocks_beyond_first_seed_cap_without_looping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            fdir.mkdir()
            (tdir / "big.txt").write_text("*.big.org\n", encoding="utf-8")
            (sdir / "big.subs.txt").write_text(
                "admin.big.org\napi.big.org\ns1.big.org\ns2.big.org\ns3.big.org\n",
                encoding="utf-8",
            )
            (sdir / "big.hosts.json").write_text(json.dumps({"_seeded": True}), encoding="utf-8")

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", []),
                patch.object(nova, "SEED_CAP", 2),
                patch.object(nova, "MAX_NEW_PROBE", 2),
            ):
                nova.cmd_monitor(argparse.Namespace(program="big", merge_file=None))
                b1 = (ddir / "big" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                hs1 = json.loads((sdir / "big.hosts.json").read_text(encoding="utf-8"))
                self.assertEqual(len(b1), 2)
                self.assertEqual(hs1["_seed_offset"], 4)

                nova.cmd_monitor(argparse.Namespace(program="big", merge_file=None))
                b2 = (ddir / "big" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                hs2 = json.loads((sdir / "big.hosts.json").read_text(encoding="utf-8"))
                self.assertEqual(len(b2), 1)
                self.assertEqual(hs2["_seed_offset"], 5)

                nova.cmd_monitor(argparse.Namespace(program="big", merge_file=None))
                b3 = (ddir / "big" / "probe_batch.txt").read_text(encoding="utf-8").splitlines()
                self.assertEqual(b3, [])

    def test_retroactive_v47_js_audit_sweeps_stored_bundles_for_sourcemaps_and_marks_audited(self):
        import hashlib

        js_code = "console.log('unchanged bundle');\n//# sourceMappingURL=main.js.map"
        js_sha = hashlib.sha256(js_code.encode("utf-8")).hexdigest()[:20]
        sm_body = json.dumps(
            {
                "version": 3,
                "sources": ["src/ops.ts"],
                "sourcesContent": ['const ep = "https://hidden-ops.demo.org/status";'],
                "mappings": "AAAA",
            }
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            (ddir / "demo" / "probe.jsonl").write_text("", encoding="utf-8")
            (ddir / "demo" / "new.txt").write_text("", encoding="utf-8")
            (sdir / "demo.js.json").write_text(
                json.dumps(
                    {
                        "https://app.demo.org/main.js": {
                            "last_url": "https://app.demo.org/main.js",
                            "sha256": js_sha,
                            "routes": [],
                            "graphql_ops": [],
                            "v28_swept": True,
                        }
                    }
                ),
                encoding="utf-8",
            )

            def fake_http(url, **kwargs):
                r = MagicMock()
                if url == "https://app.demo.org/main.js":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/javascript"}
                    r._nova_body = js_code.encode("utf-8")
                    return r, None
                if url == "https://app.demo.org/main.js.map":
                    r.status_code = 200
                    r.headers = {"Content-Type": "application/json"}
                    r._nova_body = sm_body.encode("utf-8")
                    return r, None
                r.status_code = 404
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b""
                return r, None

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "http_get", side_effect=fake_http),
                patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
            ):
                nova.cmd_verify(
                    argparse.Namespace(program="demo", probe_file=None, new_file=None, rebuild=False)
                )

            saved_js = json.loads((sdir / "demo.js.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_js["https://app.demo.org/main.js"].get("v47_js_audited"))
            subs = (sdir / "demo.subs.txt").read_text(encoding="utf-8")
            self.assertIn("hidden-ops.demo.org", subs)

    def test_diff_v47_re_audits_legacy_v42_hosts_with_cors_and_marks_v47_audited(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            (sdir / "demo.hosts.json").write_text(
                json.dumps(
                    {
                        "api-legacy.demo.org": {
                            "url": "https://api-legacy.demo.org/",
                            "http_status": 200,
                            "title": "OK",
                            "redirect": "",
                            "scripts": [],
                            "catchall": False,
                            "interesting": True,
                            "last_checked": "2026-01-01T00:00:00Z",
                            "v42_audited": True,
                        }
                    }
                ),
                encoding="utf-8",
            )

            def fake_probe(host, policy, deadline=None):
                return {
                    "host": host,
                    "url": f"https://{host}/",
                    "http_status": 200,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "body": "",
                    "inline_state": "",
                }

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "probe_host", side_effect=fake_probe),
                patch.object(nova, "check_exposures", return_value=[]) as m_exp,
                patch.object(nova, "check_cors", return_value=None) as m_cors,
                patch.object(nova, "check_exposed_services", return_value=[]) as m_svc,
                patch.object(nova, "check_openapi_routes", return_value=[]) as m_api,
                patch.object(nova, "check_graphql", return_value=None) as m_gql,
                patch.object(nova, "probe_alt_ports_batch", return_value={}) as m_alt,
            ):
                nova.cmd_diff(argparse.Namespace(program="demo", budget=5))

            m_exp.assert_called_once_with("https://api-legacy.demo.org", False)
            m_cors.assert_called_once_with("https://api-legacy.demo.org")
            m_svc.assert_called_once()
            m_api.assert_called_once()
            m_gql.assert_called_once_with("https://api-legacy.demo.org", program="demo")
            m_alt.assert_called_once()

            saved_hosts = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
            self.assertTrue(saved_hosts["api-legacy.demo.org"].get("v42_audited"))
            self.assertTrue(saved_hosts["api-legacy.demo.org"].get("v47_audited"))

    def test_js_intel_extracts_es6_template_literal_routes_esbuild_chunks_and_base32_hashes(self):
        bundle_code = (
            'import"./chunk-262V7VMP.js";'
            'import{a as x}from"./chunk-IARX3SFX.js";'
            'export class ApiClient{'
            'getPending(){return this.http.get(`${this.config.rootUrl}/frontend/user/partner-link`)}'
            'confirm(e,flag){return this.http.post(`${baseUrl}/api/v2/users/${encodeURIComponent(e)}/confirm?dry=${flag}`,{})}'
            'checkStatic(){return "/frontend/assets/logo.png";}'
            '}'
        )
        intel = js_intel.extract_js_intel(bundle_code, "https://app.demo.org/main-GWIA6H6S.js")
        self.assertIn("/frontend/user/partner-link", intel["routes"])
        self.assertIn("/api/v2/users/{param}/confirm", intel["routes"])

        chunks, _ = js_intel.extract_manifest_and_chunk_urls(bundle_code, "https://app.demo.org/sub/main-GWIA6H6S.js")
        self.assertIn("https://app.demo.org/sub/chunk-262V7VMP.js", chunks)
        self.assertIn("https://app.demo.org/sub/chunk-IARX3SFX.js", chunks)

        self.assertEqual(
            js_intel.canonical_js_key("https://app.demo.org/chunk-262V7VMP.js"),
            "https://app.demo.org/chunk-HASH.js",
        )
        self.assertEqual(
            js_intel.canonical_js_key("https://app.demo.org/chunk-settings.js"),
            "https://app.demo.org/chunk-settings.js",
        )

    def test_probe_host_respects_base_href_and_fetch_js_reads_beyond_600kb_skipping_html_fallback(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])
        html_doc = (
            '<!doctype html><html><head><base href="/">'
            '<script src="main-GWIA6H6S.js" type="module"></script>'
            '</head><body>Demo App</body></html>'
        )
        big_padding = "/*pad*/" + ("x" * 700_000)
        large_bundle = (
            f'import"./chunk-HTMLFALLBACK.js";{big_padding}\n'
            'export const cfg = {url: `${api}/api/v1/users/export`};\n'
            '//# sourceMappingURL=main-GWIA6H6S.js.map\n'
        )
        recorded_max_bytes = []

        def fake_probe_http(url, **kwargs):
            r = MagicMock()
            if url == "https://app.demo.org/":
                r.status_code = 302
                r.headers = {"Location": "/en", "Content-Type": "text/html"}
                r._nova_body = b""
                return r, None
            if url == "https://app.demo.org/en":
                r.status_code = 200
                r.headers = {"Content-Type": "text/html"}
                r._nova_body = html_doc.encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/html"}
            r._nova_body = b"not found"
            return r, None

        with (
            patch.object(nova, "resolve_a", return_value=["93.184.216.34"]),
            patch.object(nova, "http_get", side_effect=fake_probe_http),
        ):
            res = nova.probe_host("app.demo.org", policy)
        self.assertIn("https://app.demo.org/main-GWIA6H6S.js", res["scripts"])
        self.assertNotIn("https://app.demo.org/en/main-GWIA6H6S.js", res["scripts"])

        def fake_js_http(url, **kwargs):
            recorded_max_bytes.append((url, kwargs.get("max_bytes")))
            r = MagicMock()
            if url == "https://app.demo.org/main-GWIA6H6S.js":
                r.status_code = 200
                r.headers = {"Content-Type": "application/javascript"}
                r._nova_body = large_bundle.encode("utf-8")
                return r, None
            if url == "https://app.demo.org/chunk-HTMLFALLBACK.js":
                r.status_code = 200
                r.headers = {"Content-Type": "text/html; charset=utf-8"}
                r._nova_body = b"<!doctype html><html><body>SPA index</body></html>"
                return r, None
            if url == "https://app.demo.org/main-GWIA6H6S.js.map":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps({
                    "sources": ["src/app/admin.ts"],
                    "sourcesContent": ['const s = "https://hidden-v48.demo.org/admin";'],
                }).encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b""
            return r, None

        js_state = {}
        out_subs = set()
        with (
            patch.object(nova, "http_get", side_effect=fake_js_http),
            patch.dict("os.environ", {"NVIDIA_API_KEY": ""}),
        ):
            nova._fetch_and_analyze_js(
                [("https://app.demo.org/main-GWIA6H6S.js", False)],
                policy,
                js_state,
                run_diff=True,
                program="demo",
                out_subs=out_subs,
            )

        self.assertIn(("https://app.demo.org/main-GWIA6H6S.js", 1_800_000), recorded_max_bytes)
        self.assertTrue(js_state["https://app.demo.org/main-HASH.js"].get("v48_js_audited"))
        self.assertNotIn("https://app.demo.org/chunk-HTMLFALLBACK.js", js_state)
        self.assertIn("hidden-v48.demo.org", out_subs)

    def test_intraday_new_scope_flash_alerts_data_channel_immediately_with_waf_annotation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            day = "2026-12-15"
            (sdir / "_last_digest_date.txt").write_text(day, encoding="utf-8")
            (tdir / "_new_scopes.json").write_text(
                json.dumps(
                    {
                        "updated_at": 1797344668,
                        "programs": {
                            "coupang": {
                                "added_at": 1797344668,
                                "date": day,
                                "assets": ["=ljc-test.tw.coupang.com"],
                            },
                            "coinmate": {
                                "added_at": 1797344668,
                                "date": day,
                                "assets": ["=coinmate.io"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            (sdir / "coupang.hosts.json").write_text(
                json.dumps({"ljc-test.tw.coupang.com": {"http_status": 403}}),
                encoding="utf-8",
            )
            (sdir / "coinmate.hosts.json").write_text(
                json.dumps({"coinmate.io": {"http_status": 200}}),
                encoding="utf-8",
            )
            sent_texts = []

            def fake_tg_send(text, chat_id=""):
                sent_texts.append((chat_id, text))
                return True

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "TG_TOKEN", "bot-token"),
                patch.object(nova, "TG_GENERAL", "gen-chat"),
                patch.object(nova, "TG_DATA", "data-chat"),
                patch.object(nova, "tg_send_text", side_effect=fake_tg_send),
                patch.object(nova, "tg_send_report_documents", return_value=0),
                patch.object(nova, "today_str", return_value=day),
            ):
                args = argparse.Namespace(date=day, send_telegram=True, force=False, no_ai=True)
                nova.cmd_brief(args)
                nova.cmd_brief(args)

            data_msgs = [(cid, txt) for cid, txt in sent_texts if cid == "data-chat"]
            gen_msgs = [(cid, txt) for cid, txt in sent_texts if cid == "gen-chat"]
            self.assertEqual(len(gen_msgs), 0)
            self.assertEqual(len(data_msgs), 1)
            msg = data_msgs[0][1]
            self.assertIn("NOVA v5.4 NEW-SCOPE FLASH", msg)
            self.assertIn("403 WAF-BLOCKED", msg)
            self.assertIn("200 LIVE", msg)
            self.assertEqual((sdir / "_last_new_scope_ts.txt").read_text(encoding="utf-8").strip(), "1797344668")

    def test_diff_prioritizes_actionable_unaudited_hosts_and_rotates_catchall_without_starvation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            initial_hosts = {
                f"catchall-{i}.demo.org": {
                    "url": f"https://catchall-{i}.demo.org/",
                    "http_status": 200,
                    "title": "SPA",
                    "redirect": "",
                    "scripts": [],
                    "catchall": True,
                    "interesting": True,
                    "last_checked": "2026-12-01 00:00:00 UTC",
                }
                for i in range(4)
            }
            initial_hosts["dead-404.demo.org"] = {
                "url": "https://dead-404.demo.org/",
                "http_status": 404,
                "title": "Not Found",
                "redirect": "",
                "scripts": [],
                "catchall": False,
                "interesting": True,
                "last_checked": "2026-12-01 00:00:00 UTC",
            }
            initial_hosts["real-api.demo.org"] = {
                "url": "https://real-api.demo.org/",
                "http_status": 200,
                "title": "API",
                "redirect": "",
                "scripts": [],
                "catchall": False,
                "interesting": False,
                "last_checked": "2026-12-02 00:00:00 UTC",
            }
            (sdir / "demo.hosts.json").write_text(json.dumps(initial_hosts), encoding="utf-8")

            probed_order = []

            def fake_probe(host, policy, deadline=None):
                probed_order.append(host)
                st = 404 if host == "dead-404.demo.org" else 200
                ca = host.startswith("catchall-")
                return {
                    "host": host,
                    "url": f"https://{host}/",
                    "http_status": st,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": ca,
                    "body": "",
                    "inline_state": "",
                }

            audited_bases = []

            def fake_exp(base, is_catchall):
                audited_bases.append(base)
                return []

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "probe_host", side_effect=fake_probe),
                patch.object(nova, "check_exposures", side_effect=fake_exp),
                patch.object(nova, "check_cors", return_value=None),
                patch.object(nova, "check_exposed_services", return_value=[]),
                patch.object(nova, "check_openapi_routes", return_value=[]),
                patch.object(nova, "check_graphql", return_value=None),
                patch.object(nova, "probe_alt_ports_batch", return_value={}),
            ):
                # Budget=2 must pick the 1 real actionable host first rather than starving behind catchalls/404s.
                nova.cmd_diff(argparse.Namespace(program="demo", budget=2))

            self.assertIn("https://real-api.demo.org", audited_bases)
            saved = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["real-api.demo.org"].get("v47_audited"))
            # The second probed host (catchall or 404) must also be marked v47_audited so it rotates cleanly.
            second_host = [h for h in probed_order if h != "real-api.demo.org"][0]
            self.assertTrue(saved[second_host].get("v47_audited"))

    def test_probe_host_skips_unreachable_multi_ip_web_ports_and_cmd_probe_drops_stalled_tail_queue(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])
        many_ips = [f"93.184.216.{i}" for i in range(1, 10)]
        with (
            patch.object(nova, "resolve_a", return_value=many_ips),
            patch.object(nova, "_has_reachable_web_port", return_value=False) as m_tcp,
            patch.object(nova, "http_get") as m_http,
        ):
            res = nova.probe_host("gw.demo.org", policy)
        self.assertEqual(res["status"], "no-http")
        self.assertEqual(m_tcp.call_count, 2)
        m_http.assert_not_called()

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            (ddir / "demo").mkdir(parents=True)
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            (ddir / "demo" / "probe_batch.txt").write_text("hung1.demo.org\nhung2.demo.org\n", encoding="utf-8")

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "probe_host", return_value=None),
                patch.object(nova.concurrent.futures, "as_completed", side_effect=nova.concurrent.futures.TimeoutError()),
            ):
                nova.cmd_probe(argparse.Namespace(program="demo", batch_file=None))

            self.assertEqual(nova.load_queue("demo"), set())

    def test_scope_sync_extracts_in_scope_url_with_subpath_without_over_excluding_oos_subpath(self):
        import scope_sync

        sample_feed = [
            {
                "handle": "travel_demo",
                "name": "Travel Demo",
                "url": "https://hackerone.com/travel_demo",
                "submission_state": "open",
                "offers_bounties": True,
                "response_efficiency_percentage": 95,
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "https://portal.traveldemo.test/account/wallet",
                            "asset_type": "URL",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                            "instruction": "",
                        }
                    ],
                    "out_of_scope": [
                        {
                            "asset_identifier": "https://portal.traveldemo.test/blog",
                            "asset_type": "URL",
                        },
                        {
                            "asset_identifier": "https://status.traveldemo.test",
                            "asset_type": "URL",
                        },
                    ],
                },
            }
        ]
        parsed = scope_sync._parse_hackerone(sample_feed)
        self.assertEqual(len(parsed), 1)
        self.assertIn("=portal.traveldemo.test", parsed[0]["wildcards"])
        self.assertNotIn("portal.traveldemo.test", parsed[0]["excludes"])
        self.assertIn("status.traveldemo.test", parsed[0]["excludes"])

    def test_nvidia_model_lists_exclude_retired_404_ultra_model_and_have_active_failover(self):
        self.assertNotIn("nvidia/nemotron-3-ultra-550b-a55b", ai_brief.VALIDATOR_NVIDIA_MODELS)
        self.assertNotIn("nvidia/nemotron-3-ultra-550b-a55b", ai_brief.HUNTER_NVIDIA_MODELS)
        self.assertGreaterEqual(len(ai_brief.VALIDATOR_NVIDIA_MODELS), 2)
        self.assertGreaterEqual(len(ai_brief.HUNTER_NVIDIA_MODELS), 2)

    def test_supabase_rls_detector_flags_sensitive_table_rows_via_embedded_anon_jwt(self):
        import base64

        hdr = base64.urlsafe_b64encode(b'{"alg":"HS256","typ":"JWT"}').decode().rstrip("=")
        pl = base64.urlsafe_b64encode(
            json.dumps({"iss": "supabase", "ref": "abcdefghijklm123", "role": "anon"}).encode()
        ).decode().rstrip("=")
        anon_jwt = f"{hdr}.{pl}.sigdemo1234567890"
        js_code = (
            f'const url = "https://abcdefghijklm123.supabase.co";'
            f'const key = "{anon_jwt}";'
        )
        cfgs = js_intel.extract_supabase_configs(js_code)
        self.assertEqual(cfgs, [("https://abcdefghijklm123.supabase.co", anon_jwt)])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://abcdefghijklm123.supabase.co/rest/v1/":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps({
                    "paths": {
                        "/": {"get": {}},
                        "/public_posts": {"get": {}},
                        "/users": {"get": {}},
                    }
                }).encode("utf-8")
                return r, None
            if url == "https://abcdefghijklm123.supabase.co/rest/v1/users?select=*&limit=3":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps([
                    {"id": 1, "email": "alice@demo.org", "phone": "+15551234567"}
                ]).encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b""
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_http):
            hits = nova.verify_supabase_rls("https://app.demo.org/main.js", js_code)

        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["type"], "unauth-api")
        self.assertIn("missing RLS", hits[0]["evidence"])
        self.assertNotIn(anon_jwt, hits[0]["request_evidence"])

    def test_firebase_cloud_storage_and_do_spaces_open_listings_are_detected(self):
        js_code = (
            'const fbCfg = { storageBucket: "acme-kyc.firebasestorage.app" };'
            'const spaceUrl = "https://acme-backups.nyc3.digitaloceanspaces.com/archive.zip";'
        )
        cloud = js_intel.extract_cloud_urls(js_code)
        self.assertIn("https://firebasestorage.googleapis.com/v0/b/acme-kyc.firebasestorage.app/o?maxResults=25", cloud["firebase_storage_urls"])
        self.assertIn("https://acme-backups.nyc3.digitaloceanspaces.com", cloud["do_spaces_urls"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if "firebasestorage.googleapis.com" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps({
                    "items": [{"name": "users/invoice_2026.pdf", "bucket": "acme-kyc.firebasestorage.app"}]
                }).encode("utf-8")
                return r, None
            if "digitaloceanspaces.com" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/xml"}
                r._nova_body = b"<ListBucketResult><Contents><Key>db/backup_users.sql</Key></Contents></ListBucketResult>"
                return r, None
            r.status_code = 404
            r.headers = {}
            r._nova_body = b""
            return r, None

        policy = scope_guard.ProgramPolicy(program="acme", includes=["*.acme.test"])
        with patch.object(nova, "http_get", side_effect=fake_http):
            hits = nova.verify_cloud_assets("https://app.acme.test/app.js", js_code, program="acme", policy=policy)

        self.assertEqual(len(hits), 2)
        evs = " ".join(h["evidence"] for h in hits)
        self.assertIn("DigitalOcean Spaces", evs)
        self.assertIn("Firebase Cloud Storage", evs)

    def test_v50_exposures_swagger_config_follow_and_ai_infra_service_probes(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_tf_http(url, **kwargs):
            r = MagicMock()
            if url.endswith("/terraform.tfstate"):
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"version":4,"terraform_version":"1.9.0","resources":[{"type":"aws_db_instance"}]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_tf_http):
            tf_hits = nova.check_exposures("https://infra.demo.org", False)
        self.assertEqual(len(tf_hits), 1)
        self.assertIn("Terraform state", tf_hits[0]["evidence"])

        def fake_swagger_http(url, **kwargs):
            r = MagicMock()
            if url == "https://api.demo.org/v3/api-docs/swagger-config":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps({"urls": [{"url": "/internal/openapi.json"}]}).encode("utf-8")
                return r, None
            if url == "https://api.demo.org/internal/openapi.json":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps({"openapi": "3.0.1", "paths": {"/api/v1/users": {"get": {}}}}).encode("utf-8")
                return r, None
            if url == "https://api.demo.org/api/v1/users":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = json.dumps([{"id": 1, "email": "admin@demo.org", "role": "admin"}]).encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_swagger_http):
            oa_hits = nova.check_openapi_routes("https://api.demo.org", policy)
        self.assertEqual(len(oa_hits), 1)
        self.assertEqual(oa_hits[0]["url"], "https://api.demo.org/api/v1/users")

        def fake_ollama_http(url, **kwargs):
            r = MagicMock()
            if url == "https://llm.demo.org/api/tags":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"models":[{"name":"internal-rag:latest","size":4123456789,"digest":"sha256:abc123"}]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_ollama_http):
            svc_hits = nova.check_exposed_services("https://llm.demo.org", "llm.demo.org", "Ollama", "", False, True)
        self.assertEqual(len(svc_hits), 1)
        self.assertIn("Ollama LLM Server API", svc_hits[0]["evidence"])

    def test_v50_new_backend_secret_patterns_continue_past_dummy_match_and_scope_sync_api_other(self):
        import scope_sync
        import secret_verify

        do_tok = "dop_v1_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
        js_code = (
            'const exampleAws = "AKIA1234567890EXAMPLE"; // dummy example\n'
            + ("function renderPanel(){return true;}\n" * 6)
            + f'const prodDoToken = "{do_tok}";\n'
        )
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {"account": {"status": "active"}}
        with patch.object(secret_verify.requests, "get", return_value=fake_resp):
            hits = js_intel.scan_js_secrets(js_code, "https://app.demo.org/main.js", verify_live=True)
        self.assertEqual(len(hits), 1)
        self.assertIn("DigitalOcean PAT", hits[0]["evidence"])
        self.assertEqual(hits[0]["confidence"], "verified-live")

        sample_feed = [
            {
                "handle": "cloud_demo",
                "name": "Cloud Demo",
                "url": "https://hackerone.com/cloud_demo",
                "submission_state": "open",
                "offers_bounties": True,
                "response_efficiency_percentage": 95,
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "https://gateway.clouddemo.test/v1/export",
                            "asset_type": "API",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                        },
                        {
                            "asset_identifier": "*.ops.clouddemo.test",
                            "asset_type": "OTHER",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "critical",
                        },
                        {
                            "asset_identifier": "https://www.npmjs.com/package/@clouddemo/sdk",
                            "asset_type": "OTHER",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "medium",
                        },
                    ],
                    "out_of_scope": [],
                },
            }
        ]
        parsed = scope_sync._parse_hackerone(sample_feed)
        self.assertEqual(len(parsed), 1)
        self.assertIn("=gateway.clouddemo.test", parsed[0]["wildcards"])
        self.assertIn("*.ops.clouddemo.test", parsed[0]["wildcards"])
        self.assertFalse(any("npmjs.com" in w for w in parsed[0]["wildcards"]))

    def test_external_script_hijack_detects_unclaimed_s3_and_expired_domain_while_ignoring_cdns(self):
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])
        html_doc = (
            '<!doctype html><html><head>'
            '<script src="https://www.googletagmanager.com/gtm.js"></script>'
            '<script src="https://legacy-demo-assets.s3.amazonaws.com/widget.js"></script>'
            '<script src="https://abandoned-widget-vendor.io/loader.js"></script>'
            '</head><body>Demo</body></html>'
        )

        def fake_probe_http(url, **kwargs):
            r = MagicMock()
            if url == "https://app.demo.org/":
                r.status_code = 200
                r.headers = {"Content-Type": "text/html"}
                r._nova_body = html_doc.encode("utf-8")
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/html"}
            r._nova_body = b"not found"
            return r, None

        with (
            patch.object(nova, "resolve_a", return_value=["93.184.216.34"]),
            patch.object(nova, "http_get", side_effect=fake_probe_http),
        ):
            res = nova.probe_host("app.demo.org", policy)

        self.assertEqual(len(res["external_scripts"]), 2)
        self.assertFalse(any("googletagmanager.com" in u for u in res["external_scripts"]))

        def fake_verify_http(url, **kwargs):
            r = MagicMock()
            if "legacy-demo-assets.s3.amazonaws.com" in url:
                r.status_code = 404
                r.headers = {"Content-Type": "application/xml"}
                r._nova_body = b"<Error><Code>NoSuchBucket</Code></Error>"
                return r, None
            return None, "conn"

        def fake_dns_lookup(host, resolver_url=""):
            return [], []

        def fake_dns_record(host, rtype="A", resolver_url=""):
            if host == "abandoned-widget-vendor.io":
                return [], 3
            return ["1.2.3.4"], 0

        with (
            patch.object(nova, "http_get", side_effect=fake_verify_http),
            patch.object(nova, "dns_lookup", side_effect=fake_dns_lookup),
            patch.object(nova, "dns_lookup_record", side_effect=fake_dns_record),
        ):
            hits = nova.verify_external_scripts("https://app.demo.org/", res["external_scripts"], policy)

        self.assertEqual(len(hits), 2)
        self.assertTrue(all(h["type"] == "supply-chain-script" for h in hits))
        evs = " ".join(h["evidence"] for h in hits)
        self.assertIn("NoSuchBucket", evs)
        self.assertIn("abandoned-widget-vendor.io", evs)

    def test_dependency_confusion_detects_unclaimed_unscoped_npm_pkg_from_package_json_and_sourcemap(self):
        pkg_json = json.dumps({
            "name": "acme-portal",
            "dependencies": {
                "@acme/scoped-lib": "^1.0.0",
                "local-pkg": "workspace:*",
                "react": "^19.0.0",
                "acme-internal-auth-sdk": "^2.4.1",
            },
        })
        sm_json = json.dumps({
            "sources": [
                "webpack:///./node_modules/lodash/index.js",
                "webpack:///./node_modules/acme-billing-core/dist/index.js",
            ]
        })
        cands_pkg = js_intel.extract_npm_package_candidates(package_json_text=pkg_json, brand_tokens={"acme"})
        self.assertEqual(cands_pkg, ["acme-internal-auth-sdk"])
        cands_sm = js_intel.extract_npm_package_candidates(sourcemap_body=sm_json, brand_tokens={"acme"})
        self.assertEqual(cands_sm, ["acme-billing-core"])

        def fake_http(url, **kwargs):
            r = MagicMock()
            if url == "https://portal.acme.test/package.json":
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = pkg_json.encode("utf-8")
                return r, None
            if url == "https://registry.npmjs.org/acme-internal-auth-sdk":
                r.status_code = 404
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"error":"Not found"}'
                return r, None
            if "registry.npmjs.org/-/v1/search" in url:
                r.status_code = 200
                r.headers = {"Content-Type": "application/json"}
                r._nova_body = b'{"objects":[]}'
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        policy = scope_guard.ProgramPolicy(program="acme", includes=["*.acme.test"])
        with patch.object(nova, "http_get", side_effect=fake_http):
            hits = nova.check_package_json_dependency_confusion(
                "https://portal.acme.test", False, program="acme", policy=policy
            )
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["type"], "dependency-confusion")
        self.assertIn("acme-internal-auth-sdk", hits[0]["evidence"])

    def test_monitor_refreshes_passive_discovery_after_6h_ttl_even_on_same_utc_day(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            calls = []

            def fake_passive(root_dom, holder):
                calls.append(root_dom)
                holder.add(f"fresh-{len(calls)}.{root_dom}")

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "PASSIVE_SOURCES", [fake_passive]),
                patch.object(nova, "today_str", return_value="2026-12-26"),
            ):
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(len(calls), 1)
                # Within 6h on same day -> cached
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(len(calls), 1)
                # Simulate 7h elapsed on same UTC day -> refreshes passive CT discovery
                hs = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
                hs["_last_passive_ts"] = int(nova.time.time()) - (7 * 3600)
                (sdir / "demo.hosts.json").write_text(json.dumps(hs), encoding="utf-8")
                nova.cmd_monitor(argparse.Namespace(program="demo", merge_file=None))
                self.assertEqual(len(calls), 2)

    def test_cors_rejects_cloudflare_bot_cookie_and_doc_stub_and_requires_skeptic_pass(self):
        self.assertFalse(
            nova._has_app_session_cookie(
                "__cf_bm=abc123; HttpOnly; SameSite=None; Domain=vhx.tv; Expires=Tue, 29 Dec 2026 09:59:52 GMT, "
                "_cfuvid=xyz789; HttpOnly; Domain=vhx.tv"
            )
        )
        self.assertFalse(nova._has_app_session_cookie("AWSALB=token123; Path=/, ak_bmsc=bot456; Path=/"))
        self.assertTrue(
            nova._has_app_session_cookie(
                "__cf_bm=abc123; Expires=Tue, 29 Dec 2026 09:59:52 GMT, _app_session=secret999; HttpOnly"
            )
        )

        def fake_vhx_cors(url, extra_headers=None, **kwargs):
            origin = (extra_headers or {}).get("Origin", "")
            r = MagicMock()
            r.status_code = 200
            r.headers = {
                "Content-Type": "application/json; charset=utf-8",
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Access-Control-Allow-Headers": "Accept, Authorization, Content-Type",
                "Vary": "Accept-Encoding, Origin",
                "Set-Cookie": "__cf_bm=abc1234567890; HttpOnly; Expires=Tue, 29 Dec 2026 09:59:52 GMT, _cfuvid=xyz9876543210; Path=/",
            }
            r._nova_body = b'{"documentation_url":"http://dev.vhx.tv"}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_vhx_cors):
            self.assertIsNone(nova.check_cors("https://api.vhx.tv/"))

        # Deterministic pre-filter must also reject doc-stub CORS if ever handed to AI validator.
        is_fp, _ = ai_brief.deterministic_fp_check(
            {
                "type": "cors",
                "url": "https://api.vhx.tv",
                "severity_hint": "high",
                "response_evidence": 'HTTP/1.1 200\naccess-control-allow-credentials: true\n\n{"documentation_url":"http://dev.vhx.tv"}',
            }
        )
        self.assertTrue(is_fp)

        # Pass 2 Skeptic Triager must execute for CORS candidates.
        cors_cand = {
            "program": "demo",
            "type": "cors",
            "url": "https://api.demo.org/v1/profile",
            "host": "api.demo.org",
            "severity_hint": "high",
            "confidence": "strong",
            "evidence": "ACAO reflects untrusted Origin + Credentials: true",
            "request_evidence": "GET /v1/profile HTTP/1.1\nHost: api.demo.org\nOrigin: https://evil.example",
            "response_evidence": 'HTTP/1.1 200\nAccess-Control-Allow-Origin: https://evil.example\nAccess-Control-Allow-Credentials: true\n\n{"email":"ceo@demo.org","role":"owner"}',
        }
        pass1_valid = {
            "public_by_design_check": "private user profile",
            "proven_without_speculation": True,
            "verdict": "VALID",
            "confidence_score": 92,
            "rejection_reason": "",
            "title": "CORS Credentialed Leak on api.demo.org",
            "severity": "high",
            "summary": "CORS reflects origin with credentials.",
            "technical_analysis": "Confirmed live.",
            "steps_to_reproduce": ["1. Fetch with credentials"],
            "impact": "Reads user profile.",
            "remediation": "Restrict Origin allowlist.",
        }
        pass2_reject = {
            "is_public_by_design": False,
            "relies_on_unproven_speculation": True,
            "accept_for_bounty": False,
            "triager_confidence": 40,
            "na_reason": "Speculative cookie auth without proof",
        }
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-key"}),
            patch("ai_brief._query_llm_providers", side_effect=[pass1_valid, pass2_reject]) as m_llm,
        ):
            self.assertIsNone(ai_brief.validate_and_draft_report(cors_cand))
            self.assertEqual(m_llm.call_count, 2)

    def test_scope_sync_extracts_paid_hackerone_source_code_repos_and_orgs(self):
        import scope_sync

        sample_feed = [
            {
                "handle": "acme_sec",
                "name": "Acme Sec",
                "url": "https://hackerone.com/acme_sec",
                "submission_state": "open",
                "offers_bounties": True,
                "response_efficiency_percentage": 95,
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "*.acmesec.test",
                            "asset_type": "WILDCARD",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "critical",
                        },
                        {
                            "asset_identifier": "https://github.com/acme-sec/core-api.git",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "critical",
                        },
                        {
                            "asset_identifier": "https://github.com/orgs/acme-labs/repositories",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                        },
                        {
                            "asset_identifier": "https://github.com/acme-sec/excluded-demo",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                        },
                        {
                            "asset_identifier": "https://github.com/acme-sec/no-bounty-repo",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": False,
                            "max_severity": "high",
                        },
                        {
                            "asset_identifier": "https://github.com/acme-sec/low-sev-repo",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "low",
                        },
                        {
                            "asset_identifier": "https://gist.github.com/acme-sec/abc123",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                        },
                    ],
                    "out_of_scope": [
                        {"asset_identifier": "https://github.com/acme-sec/excluded-demo"},
                    ],
                },
            },
            {
                "handle": "paypal",
                "name": "PayPal",
                "url": "https://hackerone.com/paypal",
                "submission_state": "open",
                "offers_bounties": True,
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "*.paypal.com",
                            "asset_type": "URL",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "critical",
                        },
                        {
                            "asset_identifier": "manual.paypal.com",
                            "asset_type": "URL",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                            "instruction": "Manual review only - No Automated Scans.",
                        },
                        {
                            "asset_identifier": "https://github.com/paypal/paypal-checkout-components",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "high",
                        },
                    ],
                    "out_of_scope": [],
                },
            },
            {
                "handle": "blend-labs",
                "name": "Blend Labs",
                "url": "https://hackerone.com/blend-labs",
                "submission_state": "open",
                "offers_bounties": True,
                "targets": {
                    "in_scope": [
                        {
                            "asset_identifier": "https://github.com/blendlabs/blocked-repo",
                            "asset_type": "SOURCE_CODE",
                            "eligible_for_submission": True,
                            "eligible_for_bounty": True,
                            "max_severity": "critical",
                        }
                    ],
                    "out_of_scope": [],
                },
            },
        ]

        manifest = scope_sync._extract_hackerone_source_repos(sample_feed, now_ts=1798000000)
        self.assertEqual(
            [r["repo"] for r in manifest["repos"]],
            ["acme-sec/core-api", "paypal/paypal-checkout-components"],
        )
        self.assertEqual(manifest["repos"][0]["program"], "acme_sec")
        self.assertEqual([o["org"] for o in manifest["orgs"]], ["acme-labs"])

        parsed_web = scope_sync._parse_hackerone(sample_feed)
        by_slug = {p["slug"]: p for p in parsed_web}
        self.assertIn("paypal", by_slug)
        self.assertIn("*.paypal.com", by_slug["paypal"]["wildcards"])
        self.assertIn("manual.paypal.com", by_slug["paypal"]["excludes"])
        self.assertNotIn("blend-labs", by_slug)

        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp) / "targets"
            resp = MagicMock()
            resp.status_code = 200
            resp.json.return_value = sample_feed
            with patch.object(scope_sync.requests, "get", return_value=resp):
                scope_sync.sync_paid_scopes(tdir, limit=10, platforms=("hackerone",))
            saved_manifest = json.loads((tdir / "_source_repos.json").read_text(encoding="utf-8"))
            self.assertEqual(len(saved_manifest["repos"]), 2)
            self.assertEqual(len(saved_manifest["orgs"]), 1)

    def test_whitebox_audit_detects_commit_secret_and_security_diff_with_cursor_dedupe(self):
        import whitebox_audit

        self.assertFalse(whitebox_audit.is_reviewable_source_file("tests/auth_test.py"))
        self.assertFalse(whitebox_audit.is_reviewable_source_file("docs/security.md"))
        self.assertFalse(whitebox_audit.is_reviewable_source_file("package-lock.json"))
        self.assertTrue(whitebox_audit.is_reviewable_source_file("src/auth/middleware.py"))

        raw_token = "dop_v1_" + "a8f3c91d4e72b6059a2e8c14d7f3b9012e4a6c8d9f01b2c3d4e5f6a7b8c9d0e1"
        sha1 = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
        now_ts = 1798500000.0
        fresh_iso = "2026-12-28T10:00:00Z"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, fdir = root / "targets", root / "state", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            fdir.mkdir()
            (tdir / "_source_repos.json").write_text(
                json.dumps(
                    {
                        "updated_at": int(now_ts),
                        "repos": [],
                        "orgs": [
                            {
                                "program": "acme_sec",
                                "org": "acme-labs",
                                "max_severity": "critical",
                                "program_url": "https://hackerone.com/acme_sec",
                            }
                        ],
                    }
                ),
                encoding="utf-8",
            )

            detail_payload = {
                "sha": sha1,
                "html_url": f"https://github.com/acme-labs/gateway/commit/{sha1}",
                "commit": {"message": "Refactor admin route middleware"},
                "files": [
                    {
                        "filename": "tests/auth_test.py",
                        "status": "modified",
                        "patch": "@@ -1,2 +1,2 @@\n-require_auth()\n+pass\n",
                    },
                    {
                        "filename": "src/auth/middleware.py",
                        "status": "modified",
                        "patch": (
                            "@@ -14,6 +14,5 @@\n"
                            "-    if not user.is_admin or not check_permission(user, tenant_id):\n"
                            "-        raise PermissionError('forbidden')\n"
                            "+    # temporary bypass for dashboard\n"
                            "+    allow_all = True\n"
                            "+    return handler(request)\n"
                        ),
                    },
                    {
                        "filename": "src/config/cloud.py",
                        "status": "modified",
                        "patch": f"@@ -1,1 +1,2 @@\n+DIGITALOCEAN_TOKEN = '{raw_token}'\n+REGION = 'nyc3'\n",
                    },
                ],
            }

            def fake_gh_requests_get(url, headers=None, params=None, timeout=12):
                r = MagicMock()
                r.status_code = 200
                r.headers = {"X-RateLimit-Remaining": "950"}
                if url.endswith("/orgs/acme-labs/repos"):
                    r.json.return_value = [
                        {"full_name": "acme-labs/old-fork", "fork": True, "archived": False},
                        {"full_name": "acme-labs/gateway", "fork": False, "archived": False},
                    ]
                    return r
                if url.endswith("/repos/acme-labs/gateway/commits"):
                    r.json.return_value = [
                        {
                            "sha": sha1,
                            "parents": [{"sha": "0000"}],
                            "author": {"login": "alice"},
                            "commit": {
                                "message": "Refactor admin route middleware",
                                "author": {"name": "Alice", "email": "alice@acme.test"},
                                "committer": {"date": fresh_iso},
                            },
                        }
                    ]
                    return r
                if url.endswith(f"/repos/acme-labs/gateway/commits/{sha1}"):
                    r.json.return_value = detail_payload
                    return r
                r.status_code = 404
                r.json.return_value = {}
                return r

            pass1_ok = {
                "public_by_design_check": "production security flaw in commit diff",
                "proven_without_speculation": True,
                "verdict": "VALID",
                "confidence_score": 93,
                "rejection_reason": "",
                "title": "Removed Admin Authorization Guard in Gateway Middleware",
                "severity": "high",
                "summary": "Commit removes admin/tenant check.",
                "technical_analysis": "Lines removed in src/auth/middleware.py bypass check_permission.",
                "steps_to_reproduce": ["1. Inspect commit diff in src/auth/middleware.py"],
                "impact": "Unauthorized access to admin handlers.",
                "remediation": "Restore check_permission enforcement.",
            }
            pass2_ok = {
                "is_public_by_design": False,
                "relies_on_unproven_speculation": False,
                "accept_for_bounty": True,
                "triager_confidence": 92,
                "na_reason": "",
            }

            with (
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(whitebox_audit.requests, "get", side_effect=fake_gh_requests_get),
                patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
                patch("ai_brief._query_llm_providers", side_effect=[pass1_ok, pass2_ok, pass1_ok, pass2_ok]),
            ):
                res1 = whitebox_audit.run_whitebox_audit(
                    targets_dir=tdir,
                    state_dir=sdir,
                    persist_fn=nova._persist_findings,
                    now_ts=now_ts,
                    verify_live_secrets=False,
                )
                self.assertEqual(res1["repos_checked"], 1)
                self.assertEqual(res1["commits_inspected"], 1)
                self.assertEqual(res1["candidates"], 2)
                self.assertEqual(res1["saved"], 2)

                reports = list(fdir.rglob("REPORT-acme_sec-*.md"))
                self.assertEqual(len(reports), 2)
                report_names = " ".join(p.name for p in reports)
                self.assertIn("code-audit", report_names)
                self.assertIn("code-secret", report_names)
                for rp in reports:
                    self.assertNotIn(raw_token, rp.read_text(encoding="utf-8"))

                # Second run with unchanged HEAD SHA must inspect 0 commits.
                res2 = whitebox_audit.run_whitebox_audit(
                    targets_dir=tdir,
                    state_dir=sdir,
                    persist_fn=nova._persist_findings,
                    now_ts=now_ts + 600,
                    verify_live_secrets=False,
                )
                self.assertEqual(res2["commits_inspected"], 0)
                self.assertEqual(res2["saved"], 0)

    def test_code_audit_rejects_without_live_ai_and_enforces_skeptic_threshold_88(self):
        cand = {
            "program": "acme_sec",
            "type": "code-audit",
            "url": "https://github.com/acme-labs/gateway/commit/deadbeef",
            "host": "acme-labs/gateway",
            "file_path": "src/auth/middleware.py",
            "severity_hint": "high",
            "confidence": "strong",
            "evidence": "Commit deadbeef changed security-sensitive logic in src/auth/middleware.py (access-control)",
            "request_evidence": "Commit: https://github.com/acme-labs/gateway/commit/deadbeef",
            "response_evidence": "Unified Diff:\n- check_permission(user)\n+ return True\n",
        }

        # No AI credentials -> MUST reject (never fallback-draft code-audit).
        with patch.dict("os.environ", {"NVIDIA_API_KEY": ""}):
            c0 = dict(cand)
            self.assertIsNone(ai_brief.validate_and_draft_report(c0))

        # Pass 1 score 86 (< 88) -> MUST reject without calling Pass 2.
        pass1_86 = {
            "public_by_design_check": "check",
            "proven_without_speculation": True,
            "verdict": "VALID",
            "confidence_score": 86,
            "rejection_reason": "",
            "title": "Potential auth check change",
            "severity": "high",
            "summary": "Summary",
            "technical_analysis": "Analysis",
            "steps_to_reproduce": ["1. Review diff"],
            "impact": "Impact",
            "remediation": "Fix",
        }
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-key"}),
            patch("ai_brief._query_llm_providers", return_value=pass1_86) as m_low,
        ):
            self.assertIsNone(ai_brief.validate_and_draft_report(dict(cand)))
            self.assertEqual(m_low.call_count, 1)

        # Pass 1 92 + Pass 2 confidence 84 (< 88) -> MUST reject.
        pass1_92 = dict(pass1_86, confidence_score=92)
        pass2_84 = {
            "is_public_by_design": False,
            "relies_on_unproven_speculation": False,
            "accept_for_bounty": True,
            "triager_confidence": 84,
            "na_reason": "",
        }
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-key"}),
            patch("ai_brief._query_llm_providers", side_effect=[pass1_92, pass2_84]) as m_sk,
        ):
            self.assertIsNone(ai_brief.validate_and_draft_report(dict(cand)))
            self.assertEqual(m_sk.call_count, 2)

        # Pass 1 92 + Pass 2 confidence 90 -> VALID.
        pass2_90 = dict(pass2_84, triager_confidence=90)
        with (
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-key"}),
            patch("ai_brief._query_llm_providers", side_effect=[pass1_92, pass2_90]),
        ):
            draft = ai_brief.validate_and_draft_report(dict(cand))
            self.assertIsNotNone(draft)
            self.assertEqual(draft["confidence_score"], 92)

    def test_h1_intel_enriches_triage_blocks_closed_programs_and_renders_report_check(self):
        import h1_intel

        h1_intel.clear_caches()

        def fake_h1_post(url, headers=None, json=None, timeout=10):
            q = (json or {}).get("query") or ""
            r = MagicMock()
            r.status_code = 200
            if 'team(handle: "pausedprog")' in q:
                r.json.return_value = {
                    "data": {
                        "team": {
                            "handle": "pausedprog",
                            "name": "Paused Program",
                            "submission_state": "paused",
                            "offers_bounties": True,
                            "policy": "## Out of Scope\n- Anything on staging",
                        }
                    }
                }
                return r
            if 'team(handle: "paypal")' in q:
                r.json.return_value = {
                    "data": {
                        "team": {
                            "handle": "paypal",
                            "name": "PayPal",
                            "submission_state": "open",
                            "offers_bounties": True,
                            "policy": "# Welcome\n## Out of Scope\n- Marketing pages\n- Rate limiting without impact\n## Rewards\n$500+",
                        }
                    }
                }
                return r
            if "CompleteHacktivityReportIndex" in q:
                r.json.return_value = {
                    "data": {
                        "search": {
                            "nodes": [
                                {
                                    "severity_rating": "high",
                                    "total_awarded_amount": 3500,
                                    "cwe": "CWE-200",
                                    "report": {
                                        "_id": "999001",
                                        "title": "Unauthenticated internal billing export on api.paypal.com",
                                        "url": "https://hackerone.com/reports/999001",
                                    },
                                }
                            ]
                        }
                    }
                }
                return r
            r.status_code = 404
            r.json.return_value = {}
            return r

        closed_cand = {
            "program": "pausedprog",
            "type": "exposure",
            "url": "https://api.paused.test/.env",
            "host": "api.paused.test",
            "severity_hint": "critical",
            "confidence": "strong",
            "evidence": ".env exposed",
            "response_evidence": "HTTP/1.1 200\n\nDB_PASSWORD=real",
        }
        open_cand = {
            "program": "paypal",
            "type": "unauth-api",
            "url": "https://api.paypal.com/v1/internal/accounts",
            "host": "api.paypal.com",
            "severity_hint": "high",
            "confidence": "strong",
            "evidence": "Unauthenticated JSON PII leak",
            "request_evidence": "GET /v1/internal/accounts HTTP/1.1\nHost: api.paypal.com",
            "response_evidence": 'HTTP/1.1 200\n\n{"users":[{"email":"alice@paypal.com","iban":"DE893704"}]}',
        }
        pass1_ok = {
            "public_by_design_check": "private off-chain customer records",
            "proven_without_speculation": True,
            "verdict": "VALID",
            "confidence_score": 94,
            "rejection_reason": "",
            "title": "Unauthenticated Internal Account Data Exposure",
            "severity": "high",
            "summary": "Exposed internal account data.",
            "technical_analysis": "Confirmed live HTTP 200 JSON.",
            "steps_to_reproduce": ["1. GET /v1/internal/accounts"],
            "impact": "Customer PII disclosure.",
            "remediation": "Require OAuth auth.",
        }
        pass2_ok = {
            "is_public_by_design": False,
            "relies_on_unproven_speculation": False,
            "accept_for_bounty": True,
            "triager_confidence": 93,
            "na_reason": "",
        }
        captured_prompts = []

        def fake_llm(prompt, **kwargs):
            captured_prompts.append(prompt)
            return pass1_ok if len(captured_prompts) == 1 else pass2_ok

        with (
            patch.object(h1_intel.requests, "post", side_effect=fake_h1_post),
            patch.dict("os.environ", {"NVIDIA_API_KEY": "nv-test-key"}),
            patch("ai_brief._query_llm_providers", side_effect=fake_llm),
        ):
            self.assertIsNone(ai_brief.validate_and_draft_report(closed_cand))
            self.assertIn("not open for paid bounties", closed_cand.get("_rejection_reason", ""))
            self.assertEqual(len(captured_prompts), 0)

            draft = ai_brief.validate_and_draft_report(open_cand)
            self.assertIsNotNone(draft)
            self.assertEqual(len(captured_prompts), 2)
            self.assertIn("Marketing pages", captured_prompts[0])
            self.assertIn("7-QUESTION TRIAGE GATE", captured_prompts[1])
            self.assertIn("https://hackerone.com/reports/999001", captured_prompts[1])

            md = ai_brief.render_markdown_report(open_cand, draft)
            self.assertIn("## HackerOne Live Pre-Submit Check", md)
            self.assertIn("https://hackerone.com/reports/999001", md)
            self.assertIn("Marketing pages", md)

    def test_hot_surface_digest_includes_whitebox_security_commits(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, fdir = root / "targets", root / "findings"
            tdir.mkdir()
            fdir.mkdir()
            day = "2027-01-01"

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "today_str", return_value=day),
            ):
                nova._record_hot_surface("aaa_plain", new_hosts=["static1.aaa.org"])
                nova._record_hot_surface("paypal", new_commits=["paypal/checkout@a1b2c3d4 (src/auth.ts)"])
                digest = nova.build_hot_surface_digest(day)

            self.assertIn("NOVA v5.4 LIVE HOT-SURFACE DIGEST", digest)
            self.assertIn("commits: paypal/checkout@a1b2c3d4 (src/auth.ts)", digest)
            rows = [ln for ln in digest.splitlines() if ln.startswith("- ")]
            self.assertTrue(rows[0].startswith("- paypal ->"))

    def test_v54_ai_and_modern_infra_service_and_config_exposures(self):
        cases = [
            (
                "https://flowise.demo.org",
                "flowise.demo.org",
                "Flowise",
                "/api/v1/chatflows",
                "application/json",
                '[{"id":"cf-1","name":"Internal HR Bot","flowData":"{\\"nodes\\":[]}"}]',
                "Flowise",
            ),
            (
                "https://litellm.demo.org",
                "litellm.demo.org",
                "LiteLLM Proxy",
                "/model/info",
                "application/json",
                '{"data":[{"model_name":"gpt-4o-internal","litellm_params":{"model":"openai/gpt-4o"}}]}',
                "LiteLLM",
            ),
            (
                "https://n8n.demo.org",
                "n8n.demo.org",
                "n8n Workflow",
                "/rest/settings",
                "application/json",
                '{"data":{"versionCli":"1.85.0","userManagement":{"showSetupOnFirstLoad":true}}}',
                "n8n",
            ),
            (
                "https://mcp.demo.org",
                "mcp.demo.org",
                "MCP Agent Server",
                "/sse",
                "text/event-stream",
                "event: endpoint\ndata: /messages?session_id=abc123\n\n",
                "MCP SSE",
            ),
            (
                "https://flower.demo.org",
                "flower.demo.org",
                "Celery Flower",
                "/api/workers",
                "application/json",
                '{"celery@worker-1":{"active_queues":[{"name":"payments"}],"broker":{"hostname":"10.0.1.5"}}}',
                "Celery Flower",
            ),
            (
                "https://kafka.demo.org",
                "kafka.demo.org",
                "Kafka UI",
                "/api/clusters",
                "application/json",
                '[{"name":"prod-cluster","bootstrapServers":"10.0.2.10:9092","brokerCount":3}]',
                "Kafka UI",
            ),
        ]
        for base_url, host, title, match_path, ct, payload, expected in cases:
            def _make_fake(mp=match_path, content_type=ct, body_txt=payload):
                def _fake_http(url, **kwargs):
                    r = MagicMock()
                    if url.endswith(mp):
                        r.status_code = 200
                        r.headers = {"Content-Type": content_type}
                        r._nova_body = body_txt.encode("utf-8")
                        return r, None
                    r.status_code = 404
                    r.headers = {"Content-Type": "text/plain"}
                    r._nova_body = b"not found"
                    return r, None
                return _fake_http

            with patch.object(nova, "http_get", side_effect=_make_fake()):
                hits = nova.check_exposed_services(base_url, host, title, "", is_catchall=False, interesting=True)
            self.assertEqual(len(hits), 1, f"Expected detection for {expected}")
            self.assertEqual(hits[0]["type"], "service-exposure")
            self.assertIn(expected, hits[0]["evidence"])

        # Already-configured Open WebUI (onboarding=false) must NOT false-positive.
        def fake_configured_webui(url, **kwargs):
            r = MagicMock()
            r.status_code = 200 if url.endswith("/api/config") else 404
            r.headers = {"Content-Type": "application/json"}
            r._nova_body = b'{"status":true,"name":"Open WebUI","onboarding":false,"features":{"enable_signup":false}}'
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_configured_webui):
            self.assertEqual(
                nova.check_exposed_services("https://webui.demo.org", "webui.demo.org", "Open WebUI", "", False, True),
                [],
            )

        # Static /.npmrc exposure with real _authToken must trigger exposure check.
        def fake_npmrc(url, **kwargs):
            r = MagicMock()
            if url.endswith("/.npmrc"):
                r.status_code = 200
                r.headers = {"Content-Type": "text/plain"}
                r._nova_body = b"//registry.npmjs.org/:_authToken=npm_aBcDeFgHiJkLmNoPqRsTuVwXyZ1234567890\n"
                return r, None
            r.status_code = 404
            r.headers = {"Content-Type": "text/plain"}
            r._nova_body = b"not found"
            return r, None

        with patch.object(nova, "http_get", side_effect=fake_npmrc):
            exp_hits = nova.check_exposures("https://build.demo.org", catchall=False)
        self.assertEqual(len(exp_hits), 1)
        self.assertIn(".npmrc", exp_hits[0]["evidence"])

    def test_v54_modern_ai_secret_patterns_and_azure_cloudapp_bookingcom_filters(self):
        import scope_sync
        import secret_verify

        # bookingcom is excluded under POLICY_BLOCKED_HANDLES.
        self.assertIn("bookingcom", scope_sync.POLICY_BLOCKED_HANDLES)

        # Unverifiable *.cloudapp.azure.com NXDOMAIN must NOT trigger takeover alerts.
        policy = scope_guard.ProgramPolicy(program="demo", includes=["*.demo.org"])

        def fake_dns_azure(host, resolver_url=""):
            if host == "mecm.demo.org":
                return ["mecm.westeurope.cloudapp.azure.com"], []
            return [], []

        with patch.object(nova, "dns_lookup", side_effect=fake_dns_azure):
            self.assertIsNone(nova.check_takeover("mecm.demo.org", policy))

        # Modern 2026 AI & DevOps secret patterns + read-only OpenRouter verification.
        or_key = "sk-or-v1-" + "9f2a4c6e8b1d3f5a7c9e0b2d4f6a8c1e3b5d7f9a0c2e4b6d8f1a3c5e7b9d0f2a"
        js_bundle = f'const cfg = {{ routerKey: "{or_key}" }};'
        fake_resp = MagicMock()
        fake_resp.status_code = 200
        fake_resp.json.return_value = {"data": {"label": "prod-gateway"}}
        with patch.object(secret_verify.requests, "get", return_value=fake_resp):
            hits = js_intel.scan_js_secrets(js_bundle, "https://app.demo.org/main.js", verify_live=True)
        self.assertEqual(len(hits), 1)
        self.assertIn("OpenRouter API key", hits[0]["evidence"])
        self.assertEqual(hits[0]["confidence"], "verified-live")

        glsa_tok = "glsa_K9mP4xR7vN2qW8zB5cT1yH6jL3fD0sA9_e7c4b9a2"
        hits_glsa = js_intel.scan_js_secrets(f'const g = "{glsa_tok}";', "https://obs.demo.org/app.js", verify_live=False)
        self.assertEqual(len(hits_glsa), 1)
        self.assertIn("Grafana Service Account", hits_glsa[0]["evidence"])

    def test_v54_retroactive_diff_sweeps_v50_audited_hosts_and_whitebox_skips_ci_build_files(self):
        import whitebox_audit

        self.assertFalse(whitebox_audit.is_reviewable_source_file(".github/scripts/pr-bot.js"))
        self.assertFalse(whitebox_audit.is_reviewable_source_file("packages/next/taskfile-const-enum.js"))
        self.assertFalse(whitebox_audit.is_reviewable_source_file("src/auth/client.mock.ts"))
        self.assertTrue(whitebox_audit.is_reviewable_source_file("src/auth/session.ts"))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tdir, sdir, ddir, fdir = root / "targets", root / "state", root / "data", root / "findings"
            tdir.mkdir()
            sdir.mkdir()
            ddir.mkdir()
            fdir.mkdir()
            (tdir / "demo.txt").write_text("*.demo.org\n", encoding="utf-8")
            initial_hosts = {
                "done-v54.demo.org": {
                    "url": "https://done-v54.demo.org/",
                    "http_status": 200,
                    "title": "OK",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "interesting": True,
                    "last_checked": "2027-01-01 00:00:00 UTC",
                    "v42_audited": True,
                    "v47_audited": True,
                    "v50_audited": True,
                    "v54_audited": True,
                },
                "needs-v54.demo.org": {
                    "url": "https://needs-v54.demo.org/",
                    "http_status": 200,
                    "title": "LiteLLM",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "interesting": True,
                    "last_checked": "2027-01-02 00:00:00 UTC",
                    "v42_audited": True,
                    "v47_audited": True,
                    "v50_audited": True,
                },
            }
            (sdir / "demo.hosts.json").write_text(json.dumps(initial_hosts), encoding="utf-8")

            def fake_probe(host, policy, deadline=None):
                return {
                    "host": host,
                    "url": f"https://{host}/",
                    "http_status": 200,
                    "title": "LiteLLM",
                    "redirect": "",
                    "scripts": [],
                    "catchall": False,
                    "body": "",
                    "inline_state": "",
                }

            with (
                patch.object(nova, "TARGETS_DIR", tdir),
                patch.object(nova, "STATE_DIR", sdir),
                patch.object(nova, "DATA_DIR", ddir),
                patch.object(nova, "FINDINGS_DIR", fdir),
                patch.object(nova, "probe_host", side_effect=fake_probe),
                patch.object(nova, "check_exposures", return_value=[]) as m_exp,
                patch.object(nova, "check_exposed_services", return_value=[]) as m_svc,
                patch.object(nova, "check_openapi_routes", return_value=[]),
                patch.object(nova, "check_graphql", return_value=None),
                patch.object(nova, "probe_alt_ports_batch", return_value={}),
            ):
                nova.cmd_diff(argparse.Namespace(program="demo", budget=1))

            self.assertEqual([c.args[0] for c in m_exp.call_args_list], ["https://needs-v54.demo.org"])
            self.assertEqual(len(m_svc.call_args_list), 1)
            saved = json.loads((sdir / "demo.hosts.json").read_text(encoding="utf-8"))
            self.assertTrue(saved["needs-v54.demo.org"].get("v54_audited"))


if __name__ == "__main__":
    unittest.main()
