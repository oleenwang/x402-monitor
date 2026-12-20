#!/usr/bin/env python3
"""Offline unit tests for the x402 public reliability monitor.

Run from the product directory:
    python3 -m unittest discover -s tests -v

Everything here uses loopback mock HTTP servers only; no real endpoint is
contacted. X402MONITOR_ALLOW_LOCAL / allow_local=True is the explicit
test-only switch that lets the SSRF guard reach loopback.
"""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

PRODUCT_DIR = Path(__file__).resolve().parents[1]
if str(PRODUCT_DIR) not in sys.path:
    sys.path.insert(0, str(PRODUCT_DIR))

import monitor  # noqa: E402


VALID_ASSET = "0x" + "1" * 40
VALID_PAYTO = "0x" + "2" * 40
_OMIT = object()


def option(**overrides):
    value = {
        "scheme": "exact",
        "network": "eip155:8453",
        "asset": VALID_ASSET,
        "payTo": VALID_PAYTO,
        "amount": "10000",
        "extra": {"name": "USD Coin", "version": "2"},
    }
    for key, item in overrides.items():
        if item is _OMIT:
            value.pop(key, None)
        else:
            value[key] = item
    return value


def challenge(**option_overrides):
    return {
        "x402Version": 2,
        "resource": {"url": "https://example.com/resource"},
        "accepts": [option(**option_overrides)],
    }


def b64_json(payload):
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")


class MockState:
    def __init__(self, discovery_status=200):
        self.discovery_status = discovery_status
        self.requests = []
        self.lock = threading.Lock()

    def record(self, entry):
        with self.lock:
            self.requests.append(entry)

    def snapshot(self):
        with self.lock:
            return list(self.requests)

    def clear(self):
        with self.lock:
            self.requests.clear()


class MockHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):  # noqa: A002 - silence test output
        return

    def _send(self, status, body=b"", extra_headers=None, content_type="application/json"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            for key, value in (extra_headers or {}).items():
                self.send_header(key, value)
            self.send_header("Connection", "close")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
        except OSError:
            # Client may have disconnected (e.g. timeout tests).
            pass
        self.close_connection = True

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        state = self.server.state
        state.record(
            {
                "method": self.command,
                "path": self.path,
                "ua": self.headers.get("User-Agent"),
                "content_type": self.headers.get("Content-Type"),
                "body": body,
                "authorization": self.headers.get("Authorization"),
                "payment_signature": self.headers.get("PAYMENT-SIGNATURE"),
                "x_payment": self.headers.get("X-PAYMENT"),
            }
        )
        path = self.path.split("?", 1)[0]
        if path == "/.well-known/x402":
            if state.discovery_status == 200:
                self._send(200, json.dumps({"x402Version": 2, "resources": []}))
            else:
                self._send(state.discovery_status, "not found", content_type="text/plain")
            return
        good = challenge()
        good_body = json.dumps(good).encode("utf-8")
        good_header = {"PAYMENT-REQUIRED": b64_json(good)}
        if path == "/good":
            self._send(402, good_body, good_header)
        elif path == "/permit2":
            permit2 = challenge(extra={"assetTransferMethod": "permit2"})
            self._send(
                402,
                json.dumps(permit2).encode("utf-8"),
                {"PAYMENT-REQUIRED": b64_json(permit2)},
            )
        elif path == "/grade-b":
            missing_version = challenge(extra={"name": "USD Coin"})
            self._send(
                402,
                json.dumps(missing_version).encode("utf-8"),
                {"PAYMENT-REQUIRED": b64_json(missing_version)},
            )
        elif path == "/grade-c":
            payload = {
                "x402Version": 1,
                "accepts": [
                    {
                        "scheme": "exact",
                        "network": "eip155:8453",
                        "asset": VALID_ASSET,
                        "payTo": VALID_PAYTO,
                        "amount": "10000",
                    }
                ],
            }
            # Valid JSON body, malformed version/resource/extra fields.
            self._send(
                402,
                json.dumps({"x402Version": 1, "error": "payment required"}),
                {"PAYMENT-REQUIRED": b64_json(payload)},
            )
        elif path == "/bad-body":
            self._send(402, b"this is not json at all", good_header)
        elif path == "/missing-header":
            self._send(402, json.dumps({"error": "payment required"}))
        elif path == "/bad-header":
            self._send(402, good_body, {"PAYMENT-REQUIRED": "!!!not-base64!!!"})
        elif path == "/non-402":
            self._send(200, json.dumps({"ok": True}))
        elif path == "/post-only":
            if self.command == "POST":
                self._send(402, good_body, good_header)
            else:
                self._send(404, "<html><body>not found</body></html>", content_type="text/html")
        elif path == "/redirect-good":
            self._send(302, "", {"Location": "/good"}, content_type="text/plain")
        elif path == "/redirect-loop":
            self._send(302, "", {"Location": "/redirect-loop"}, content_type="text/plain")
        elif path == "/slow":
            time.sleep(0.8)
            self._send(402, good_body, good_header)
        else:
            self._send(404, json.dumps({"error": "not found"}))

    def do_GET(self):  # noqa: N802
        self._handle()

    def do_POST(self):  # noqa: N802
        self._handle()


class MockMonitorServer:
    def __init__(self, discovery_status=200):
        self.state = MockState(discovery_status)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        self.httpd.daemon_threads = True
        self.httpd.state = self.state
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base_url(self):
        host, port = self.httpd.server_address[:2]
        return f"http://{host}:{port}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)


def closed_loopback_url():
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return f"http://127.0.0.1:{port}/unreachable"


class MonitorTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = MockMonitorServer(discovery_status=200).start()
        cls.no_discovery = MockMonitorServer(discovery_status=404).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.stop()
        cls.no_discovery.stop()

    def setUp(self):
        self.server.state.clear()
        self.no_discovery.state.clear()

    def entry(self, endpoint_id, path, label=None, note=""):
        return {
            "id": endpoint_id,
            "url": f"{self.server.base_url}{path}",
            "owner_label": label or f"Label for {endpoint_id}",
            "note": note,
        }

    # -- endpoint configuration ------------------------------------------

    def test_load_endpoints_valid_and_invalid(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / "good.json"
            good.write_text(
                json.dumps(
                    [
                        {
                            "id": "one",
                            "url": "https://example.com/v1/one",
                            "owner_label": "Example",
                            "note": "A note",
                        },
                        {"id": "two", "url": "https://example.com/v1/two", "owner_label": "Example"},
                    ]
                ),
                encoding="utf-8",
            )
            loaded = monitor.load_endpoints(good)
            self.assertEqual([e["id"] for e in loaded], ["one", "two"])
            self.assertEqual(loaded[0]["note"], "A note")
            self.assertEqual(loaded[1]["note"], "")

            bad_cases = [
                {"not": "a list"},
                [{"id": "x", "url": "https://example.com", "owner_label": "X"}, {"id": "x", "url": "https://example.com", "owner_label": "X"}],
                [{"id": "x", "url": " ", "owner_label": "X"}],
                [{"id": "x", "url": "https://example.com"}],
                [],
            ]
            for index, payload in enumerate(bad_cases):
                bad = Path(td) / f"bad-{index}.json"
                bad.write_text(json.dumps(payload), encoding="utf-8")
                with self.subTest(index=index):
                    with self.assertRaises(monitor.EndpointConfigError):
                        monitor.load_endpoints(bad)

    def test_shipped_endpoints_are_fixed_public_list(self):
        endpoints = monitor.load_endpoints(PRODUCT_DIR / "endpoints.json")
        self.assertEqual(len(endpoints), 13)
        self.assertEqual(len({e["id"] for e in endpoints}), 13)
        for item in endpoints:
            parsed = monitor.parse_target_url(item["url"])
            self.assertEqual(parsed.scheme, "https")
            self.assertEqual(parsed.query, "")
            self.assertNotIn(parsed.host, {"localhost", "127.0.0.1", "::1"})
        hosts = [monitor.parse_target_url(e["url"]).host for e in endpoints]
        self.assertEqual(hosts.count("47.85.56.25.sslip.io"), 7)
        self.assertEqual(hosts.count("api.skdatalabs.com"), 4)
        self.assertEqual(hosts.count("app.popadex.com"), 2)
        labels = {e["owner_label"] for e in endpoints}
        self.assertEqual(
            labels,
            {"DocSmith (our service)", "SKDataLabs (third party)", "PopaDex (third party)"},
        )
        self.assertEqual(
            {e["url"] for e in endpoints if "47.85.56.25.sslip.io" in e["url"]},
            {
                "https://47.85.56.25.sslip.io/v1/text/extract",
                "https://47.85.56.25.sslip.io/v1/table/normalize",
                "https://47.85.56.25.sslip.io/v1/invoice/parse",
                "https://47.85.56.25.sslip.io/v1/document/preview",
                "https://47.85.56.25.sslip.io/v1/audit/endpoint",
                "https://47.85.56.25.sslip.io/v1/audit/batch",
                "https://47.85.56.25.sslip.io/v1/x402/reliability-report",
            },
        )

    # -- check logic / grades ---------------------------------------------

    def test_compliant_endpoint_grades_a(self):
        report = monitor.check_url(self.server.base_url + "/good", allow_local=True, timeout=3)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["score"], "14/14")
        self.assertEqual(report["status"], 402)
        self.assertIsNone(report["error"])
        self.assertEqual(len(report["checks"]), 14)
        self.assertTrue(all(c["status"] == "pass" for c in report["checks"]))
        self.assertEqual(report["request"]["methodUsed"], "GET")
        self.assertFalse(report["request"]["postAttempted"])

    def test_post_fallback_selects_post_402_and_grades_a(self):
        report = monitor.check_url(self.server.base_url + "/post-only", allow_local=True, timeout=3)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["score"], "14/14")
        self.assertEqual(report["status"], 402)
        self.assertEqual(report["request"]["getStatus"], 404)
        self.assertEqual(report["request"]["methodUsed"], "POST")
        self.assertTrue(report["request"]["postAttempted"])
        sent = [r for r in self.server.state.snapshot() if r["path"] == "/post-only"]
        self.assertEqual([r["method"] for r in sent], ["GET", "POST"])
        self.assertEqual(sent[1]["body"], b"{}")
        self.assertTrue(sent[1]["content_type"].lower().startswith("application/json"))
        self.assertIsNone(report["error"])

    def test_bad_body_grades_b_only_body_check_fails(self):
        item = monitor.probe_endpoint(self.entry("bad-body", "/bad-body"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "B")
        self.assertEqual(item["passed"], 13)
        self.assertEqual(item["total"], 14)
        self.assertEqual(item["score"], "13/14")
        self.assertEqual(item["failing"], ["response_body_json"])
        self.assertEqual(item["status"], 402)
        self.assertIsNone(item["error"])
        detail = next(c["detail"] for c in item["checks"] if c["id"] == "response_body_json")
        self.assertIn("not valid UTF-8 JSON", detail)

    def test_missing_header_grades_f_and_skips_downstream(self):
        item = monitor.probe_endpoint(self.entry("missing-header", "/missing-header"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "F")
        self.assertEqual(item["passed"], 3)
        self.assertEqual(item["total"], 14)
        self.assertEqual(item["failing"], ["payment_required_header"])
        self.assertEqual(item["status"], 402)
        statuses = {c["id"]: c["status"] for c in item["checks"]}
        self.assertEqual(statuses["http_402"], "pass")
        self.assertEqual(statuses["payment_required_header"], "fail")
        self.assertEqual(statuses["response_body_json"], "pass")
        self.assertEqual(statuses["discovery_document"], "pass")
        self.assertEqual(list(statuses.values()).count("skip"), 10)
        self.assertIsNone(item["error"])

    def test_non_402_after_get_and_post_grades_f(self):
        item = monitor.probe_endpoint(self.entry("non-402", "/non-402"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "F")
        self.assertEqual(item["passed"], 2)
        self.assertEqual(item["total"], 14)
        self.assertEqual(item["status"], 200)
        self.assertEqual(item["failing"], ["http_402", "payment_required_header"])
        self.assertIsNone(item["error"])
        sent = [r["method"] for r in self.server.state.snapshot() if r["path"] == "/non-402"]
        self.assertEqual(sent, ["GET", "POST"])
        http_check = next(c for c in item["checks"] if c["id"] == "http_402")
        self.assertIn("GET returned HTTP 200 and POST returned HTTP 200", http_check["detail"])

    def test_bad_header_grades_f(self):
        item = monitor.probe_endpoint(self.entry("bad-header", "/bad-header"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "F")
        self.assertEqual(item["passed"], 3)
        self.assertEqual(item["failing"], ["payment_required_header"])
        statuses = {c["id"]: c["status"] for c in item["checks"]}
        self.assertEqual(statuses["payment_required_header"], "fail")
        self.assertEqual(statuses["response_body_json"], "pass")
        self.assertEqual(statuses["discovery_document"], "pass")

    def test_grade_b_missing_extra_version_and_discovery_failure(self):
        item = monitor.probe_endpoint(self.entry("grade-b", "/grade-b"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "B")
        self.assertEqual(item["passed"], 13)
        self.assertEqual(item["failing"], ["extra_version"])

        report = monitor.check_url(
            self.no_discovery.base_url + "/good", allow_local=True, timeout=3
        )
        self.assertEqual(report["grade"], "B")
        self.assertEqual(report["score"], "13/14")
        checks = {c["id"]: c["status"] for c in report["checks"]}
        self.assertEqual(checks["discovery_document"], "fail")
        self.assertEqual(report["status"], 402)
        self.assertIsNone(report["error"])

    def test_grade_c_boundary_exact(self):
        item = monitor.probe_endpoint(self.entry("grade-c", "/grade-c"), allow_local=True, timeout=3)
        self.assertEqual(item["grade"], "C")
        self.assertEqual(item["passed"], 10)
        self.assertEqual(item["total"], 14)
        self.assertEqual(item["score"], "10/14")
        self.assertEqual(
            item["failing"],
            ["x402_version", "resource_object", "extra_name", "extra_version"],
        )
        self.assertEqual(item["status"], 402)
        self.assertIsNone(item["error"])

    def test_permit2_exemption_is_inherited(self):
        report = monitor.check_url(self.server.base_url + "/permit2", allow_local=True, timeout=3)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["score"], "14/14")
        checks = {c["id"]: c for c in report["checks"]}
        self.assertEqual(checks["extra_name"]["status"], "pass")
        self.assertEqual(checks["extra_version"]["status"], "pass")
        self.assertIn("Permit2", checks["extra_name"]["detail"])

    def test_unreachable_endpoint_recorded_honestly_as_f(self):
        url = closed_loopback_url()
        item = monitor.probe_endpoint(
            {"id": "unreachable", "url": url, "owner_label": "Test", "note": ""},
            allow_local=True,
            timeout=2,
        )
        self.assertEqual(item["grade"], "F")
        self.assertEqual(item["passed"], 0)
        self.assertEqual(item["total"], 14)
        self.assertEqual(item["score"], "0/14")
        self.assertIsNone(item["status"])
        self.assertEqual(item["failing"], ["http_402"])
        self.assertIsInstance(item["error"], str)
        self.assertTrue(item["error"])
        self.assertIsInstance(item["latency_ms"], int)
        self.assertGreaterEqual(item["latency_ms"], 0)
        statuses = {c["id"]: c["status"] for c in item["checks"]}
        self.assertEqual(statuses["http_402"], "fail")
        self.assertEqual(statuses["discovery_document"], "skip")

    def test_timeout_is_enforced_and_recorded(self):
        item = monitor.probe_endpoint(self.entry("slow", "/slow"), allow_local=True, timeout=0.25)
        self.assertEqual(item["grade"], "F")
        self.assertIsNone(item["status"])
        self.assertIn("timed out", item["error"].lower())
        self.assertEqual(item["failing"], ["http_402"])
        self.assertEqual(item["passed"], 0)

    def test_redirects_are_followed_with_a_limit(self):
        report = monitor.check_url(
            self.server.base_url + "/redirect-good", allow_local=True, timeout=3
        )
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["status"], 402)
        self.assertEqual(report["request"]["redirects"], 1)
        self.assertTrue(report["request"]["finalUrl"].endswith("/good"))

        looped = monitor.check_url(
            self.server.base_url + "/redirect-loop", allow_local=True, timeout=3
        )
        self.assertEqual(looped["grade"], "F")
        self.assertIsNone(looped["status"])
        self.assertIn("redirect limit", looped["error"])
        sent = [r for r in self.server.state.snapshot() if r["path"] == "/redirect-loop"]
        # One initial request plus three allowed redirect hops.
        self.assertEqual(len(sent), 4)

    def test_ssrf_guard_blocks_loopback_and_metadata_without_test_flag(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(monitor.ALLOW_LOCAL_ENV, None)
            old_mode = monitor._SSRF_TEST_MODE
            monitor._SSRF_TEST_MODE = False
            try:
                self.assertFalse(monitor.allow_local_enabled())
                blocked_urls = [
                    self.server.base_url + "/good",
                    "http://169.254.169.254/latest/meta-data",
                    "http://10.0.0.1/private",
                    "http://[::1]/loopback",
                    "ftp://example.com/file",
                    "https://user:pass@example.com/",
                ]
                for url in blocked_urls:
                    with self.subTest(url=url):
                        with self.assertRaises(monitor.URLBlockedError):
                            monitor.check_url(url, allow_local=False, timeout=2)
                self.assertEqual(self.server.state.snapshot(), [])
            finally:
                monitor._SSRF_TEST_MODE = old_mode

    def test_production_opener_honours_proxy_environment(self):
        env = {
            "HTTP_PROXY": "http://proxy.example:3128",
            "http_proxy": "http://proxy.example:3128",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            for key in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy"):
                os.environ.pop(key, None)
            opener = monitor._build_opener(False)
            handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertEqual(len(handlers), 1)
            self.assertEqual(handlers[0].proxies.get("http"), "http://proxy.example:3128")
            # The test-only local opener is built with ProxyHandler({}); urllib
            # then installs no proxy_open methods, so loopback mocks are direct.
            local_opener = monitor._build_opener(True)
            self.assertFalse(
                any(isinstance(h, urllib.request.ProxyHandler) for h in local_opener.handlers)
            )

    # -- outputs, history, site -------------------------------------------

    def test_run_monitor_outputs_shape_history_append_and_html(self):
        closed_url = closed_loopback_url()
        endpoints = [
            self.entry("good", "/good", label="Good Endpoint", note="Compliant mock."),
            self.entry("bad-body", "/bad-body"),
            self.entry("missing-header", "/missing-header"),
            self.entry("non-402", "/non-402"),
            self.entry("post-only", "/post-only"),
            self.entry("grade-c", "/grade-c"),
            {"id": "unreachable", "url": closed_url, "owner_label": "Unreachable Mock", "note": ""},
        ]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "site"
            report = monitor.run_monitor(endpoints, out, timeout=2, allow_local=True)
            self.assertEqual(
                set(report), {"generated_at", "monitor_version", "endpoints", "summary"}
            )
            self.assertEqual(report["monitor_version"], "1.0")
            self.assertTrue(report["generated_at"].endswith("Z"))
            latest = json.loads((out / "latest.json").read_text(encoding="utf-8"))
            self.assertEqual(latest, report)
            self.assertEqual(
                [e["id"] for e in latest["endpoints"]],
                ["good", "bad-body", "missing-header", "non-402", "post-only", "grade-c", "unreachable"],
            )
            required = {
                "id", "url", "label", "status", "grade", "score", "passed", "total",
                "failing", "checked_at", "latency_ms", "error",
            }
            for item in latest["endpoints"]:
                self.assertTrue(required.issubset(item.keys()), item["id"])
                self.assertIn(item["grade"], ("A", "B", "C", "F"))
                self.assertIsInstance(item["passed"], int)
                self.assertIsInstance(item["total"], int)
                self.assertEqual(item["total"], 14)
                self.assertEqual(item["score"], f"{item['passed']}/{item['total']}")
                self.assertEqual(item["total"], len(item["checks"]))
                self.assertEqual(
                    item["passed"], sum(1 for c in item["checks"] if c["status"] == "pass")
                )
                self.assertEqual(
                    item["failing"], [c["id"] for c in item["checks"] if c["status"] == "fail"]
                )
                self.assertIsInstance(item["latency_ms"], int)
                self.assertGreaterEqual(item["latency_ms"], 0)
                self.assertTrue(item["checked_at"].endswith("Z"))
                self.assertIsInstance(item["failing"], list)
            by_id = {e["id"]: e for e in latest["endpoints"]}
            expected_grades = {
                "good": "A", "bad-body": "B", "missing-header": "F",
                "non-402": "F", "post-only": "A", "grade-c": "C", "unreachable": "F",
            }
            self.assertEqual({k: v["grade"] for k, v in by_id.items()}, expected_grades)
            self.assertEqual(by_id["good"]["label"], "Good Endpoint")
            self.assertEqual(by_id["good"]["url"], f"{self.server.base_url}/good")
            self.assertIsNone(by_id["good"]["error"])
            self.assertIsNone(by_id["non-402"]["error"])
            self.assertEqual(by_id["non-402"]["status"], 200)
            self.assertIsNone(by_id["unreachable"]["status"])
            self.assertIsInstance(by_id["unreachable"]["error"], str)
            self.assertTrue(by_id["unreachable"]["error"])

            summary = latest["summary"]
            self.assertEqual(summary["total_endpoints"], 7)
            self.assertEqual(summary["grades"], {"A": 2, "B": 1, "C": 1, "F": 3})
            self.assertEqual(summary["total_checks"], 98)
            self.assertEqual(
                summary["total_passed_checks"], sum(e["passed"] for e in latest["endpoints"])
            )
            self.assertEqual(summary["http_402"], 5)
            self.assertEqual(summary["errors"], 1)
            self.assertEqual(sum(summary["grades"].values()), summary["total_endpoints"])

            # Request hygiene: polite UA on every request, no credentials or
            # payment headers, GET first, POST fallback only where GET != 402.
            requests = self.server.state.snapshot()
            self.assertTrue(requests)
            for req in requests:
                self.assertEqual(req["ua"], "x402-reliability-monitor/1.0 (+https://github.com/oleenwang)")
                self.assertIsNone(req["authorization"])
                self.assertIsNone(req["payment_signature"])
                self.assertIsNone(req["x_payment"])
                if req["method"] == "GET":
                    self.assertEqual(req["body"], b"")
            post_paths = {r["path"] for r in requests if r["method"] == "POST"}
            self.assertEqual(post_paths, {"/non-402", "/post-only"})
            for path in ("/good", "/bad-body", "/missing-header", "/grade-c", "/post-only", "/non-402"):
                methods = [r["method"] for r in requests if r["path"] == path]
                self.assertEqual(methods[0], "GET", path)
                if path in ("/good", "/bad-body", "/missing-header", "/grade-c"):
                    self.assertEqual(methods, ["GET"], path)
                else:
                    self.assertEqual(methods, ["GET", "POST"], path)
            discovery_methods = [r for r in requests if r["path"] == "/.well-known/x402"]
            self.assertTrue(discovery_methods)
            self.assertTrue(all(r["method"] == "GET" for r in discovery_methods))

            # History: one compact JSON object per endpoint per run; append-only.
            history_path = out / monitor.HISTORY_FILE
            first_lines = history_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(first_lines), 7)
            first_records = [json.loads(line) for line in first_lines]
            self.assertEqual([r["id"] for r in first_records], [e["id"] for e in latest["endpoints"]])
            for record, item in zip(first_records, latest["endpoints"]):
                self.assertEqual(record["generated_at"], report["generated_at"])
                self.assertEqual(record["grade"], item["grade"])
                self.assertEqual(record["score"], item["score"])
                self.assertEqual(record["passed"], item["passed"])
                self.assertEqual(record["total"], item["total"])
                self.assertEqual(record["status"], item["status"])
                self.assertEqual(record["failing"], item["failing"])
                self.assertEqual(record["latency_ms"], item["latency_ms"])
                self.assertEqual(record["error"], item["error"])
                self.assertNotIn("\n", json.dumps(record))

            second = monitor.run_monitor(endpoints, out, timeout=2, allow_local=True)
            second_lines = history_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(second_lines), 14)
            self.assertEqual(second_lines[:7], first_lines)
            self.assertEqual(
                [json.loads(line)["generated_at"] for line in second_lines[7:]],
                [second["generated_at"]] * 7,
            )

            # Endpoint snapshot equals the input list.
            snapshot = json.loads((out / "endpoints.json").read_text(encoding="utf-8"))
            self.assertEqual(snapshot, endpoints)

            # Static site: all ids/grades present, self-contained, no external assets.
            index_text = (out / "index.html").read_text(encoding="utf-8")
            methodology_text = (out / "methodology.html").read_text(encoding="utf-8")
            for item in latest["endpoints"]:
                self.assertIn(item["id"], index_text)
                self.assertIn(f'data-grade="{item["grade"]}"', index_text)
                for cid in item["failing"]:
                    self.assertIn(cid, index_text)
            self.assertIn("Good Endpoint", index_text)
            self.assertIn("Compliant mock.", index_text)
            self.assertIn("Error recorded:", index_text)
            self.assertIn("Grade counts", index_text)
            self.assertIn('href="methodology.html"', index_text)
            self.assertIn('href="methodology.html"', methodology_text)
            self.assertIn("What is NOT checked", methodology_text)
            self.assertIn("Permit2", methodology_text)
            self.assertIn("first", methodology_text.lower())
            self.assertIn("may change", methodology_text.lower())
            for page in (index_text, methodology_text):
                lowered = page.lower()
                self.assertNotIn("<link", lowered)
                self.assertNotIn("<img", lowered)
                self.assertNotIn("<script src", lowered)
                self.assertNotIn("@import", lowered)
                self.assertNotIn("url(http", lowered)
                self.assertIn("<style>", lowered)
            self.assertIn("<script>", index_text)  # optional inline filter only
            self.assertNotIn("<script>", methodology_text)

    def test_html_escapes_untrusted_labels_and_notes(self):
        endpoints = [
            self.entry(
                "xss-echo",
                "/good",
                label='<script>alert("x")</script> & Co',
                note='<img src=x onerror=alert(1)>',
            )
        ]
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "site"
            monitor.run_monitor(endpoints, out, timeout=2, allow_local=True)
            index_text = (out / "index.html").read_text(encoding="utf-8")
            self.assertNotIn('<script>alert("x")</script>', index_text)
            self.assertNotIn("<img src=x", index_text)
            self.assertIn("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; &amp; Co", index_text)
            self.assertIn("&lt;img src=x onerror=alert(1)&gt;", index_text)

    # -- CLI ---------------------------------------------------------------

    def test_dry_run_echoes_list_without_network_or_writes(self):
        with tempfile.TemporaryDirectory() as td:
            ep_file = Path(td) / "endpoints.json"
            # Point at the mock on purpose: if dry-run touched the network or
            # wrote output, the assertions below would catch it.
            ep_file.write_text(
                json.dumps(
                    [{"id": "dry", "url": self.server.base_url + "/good", "owner_label": "Dry Run", "note": "echo me"}]
                ),
                encoding="utf-8",
            )
            out = Path(td) / "not-created"
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                rc = monitor.main(
                    ["run", "--endpoints", str(ep_file), "--out", str(out), "--dry-run"]
                )
            self.assertEqual(rc, 0)
            text = buffer.getvalue()
            self.assertIn("Dry run", text)
            self.assertIn("dry", text)
            self.assertIn("Dry Run", text)
            self.assertIn("/good", text)
            self.assertIn("echo me", text)
            self.assertFalse(out.exists())
            self.assertEqual(self.server.state.snapshot(), [])

    def test_cli_run_with_allow_local_env(self):
        with tempfile.TemporaryDirectory() as td:
            ep_file = Path(td) / "endpoints.json"
            ep_file.write_text(
                json.dumps([self.entry("cli-good", "/good", label="CLI Good")]),
                encoding="utf-8",
            )
            out = Path(td) / "site"
            stdout = io.StringIO()
            stderr = io.StringIO()
            with mock.patch.dict(os.environ, {monitor.ALLOW_LOCAL_ENV: "1"}, clear=False):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    rc = monitor.main(
                        [
                            "run",
                            "--endpoints", str(ep_file),
                            "--out", str(out),
                            "--timeout", "3",
                        ]
                    )
            self.assertEqual(rc, 0, stderr.getvalue())
            self.assertIn("WARNING", stderr.getvalue())
            self.assertIn("[A] 14/14 HTTP 402", stdout.getvalue())
            self.assertIn("cli-good", stdout.getvalue())
            latest = json.loads((out / "latest.json").read_text(encoding="utf-8"))
            self.assertEqual(latest["endpoints"][0]["grade"], "A")
            self.assertEqual(latest["summary"]["grades"], {"A": 1, "B": 0, "C": 0, "F": 0})
            self.assertTrue((out / "index.html").is_file())
            self.assertTrue((out / "methodology.html").is_file())
            self.assertTrue((out / "endpoints.json").is_file())
            self.assertEqual(len((out / "history.jsonl").read_text(encoding="utf-8").splitlines()), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
