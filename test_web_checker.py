"""Tests for web_checker. Grading tests need no network; the fixture
test runs a local http.server on 127.0.0.1.
Run: python3 -m unittest -v
"""

import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

import web_checker as wc

FULL_HEADERS = {
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=()",
}


class GradeHeadersTests(unittest.TestCase):
    def test_all_present_grades_a(self):
        findings = wc.grade_headers(FULL_HEADERS)
        self.assertTrue(all(f["present"] for f in findings))
        self.assertEqual(wc.header_grade(findings), "A")

    def test_none_present_grades_f(self):
        findings = wc.grade_headers({})
        self.assertTrue(all(not f["present"] for f in findings))
        self.assertEqual(wc.header_grade(findings), "F")

    def test_partial_grade(self):
        headers = {"X-Content-Type-Options": "nosniff",
                   "Referrer-Policy": "no-referrer",
                   "X-Frame-Options": "SAMEORIGIN"}
        findings = wc.grade_headers(headers)
        self.assertEqual(wc.header_grade(findings), "D")  # 3 of 6

    def test_header_names_case_insensitive(self):
        findings = wc.grade_headers({"x-content-type-options": "nosniff"})
        by_name = {f["header"]: f for f in findings}
        self.assertTrue(by_name["x-content-type-options"]["present"])

    def test_frame_ancestors_counts_as_frame_options(self):
        headers = {"Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'"}
        findings = wc.grade_headers(headers)
        by_name = {f["header"]: f for f in findings}
        self.assertTrue(by_name["x-frame-options"]["present"])
        self.assertIn("frame-ancestors", by_name["x-frame-options"]["value"])

    def test_bad_nosniff_value_noted(self):
        findings = wc.grade_headers({"X-Content-Type-Options": "sniff"})
        by_name = {f["header"]: f for f in findings}
        self.assertTrue(by_name["x-content-type-options"]["present"])
        self.assertIn("nosniff", by_name["x-content-type-options"]["note"])


class CookieFlagTests(unittest.TestCase):
    def test_full_flags(self):
        cookies = wc.parse_cookie_flags(
            ["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"])
        self.assertEqual(cookies[0]["name"], "session")
        self.assertTrue(cookies[0]["secure"])
        self.assertTrue(cookies[0]["httponly"])
        self.assertEqual(cookies[0]["samesite"], "Lax")

    def test_missing_flags(self):
        cookies = wc.parse_cookie_flags(["tracker=xyz; Path=/"])
        self.assertFalse(cookies[0]["secure"])
        self.assertFalse(cookies[0]["httponly"])
        self.assertIsNone(cookies[0]["samesite"])

    def test_multiple_cookies(self):
        cookies = wc.parse_cookie_flags(
            ["a=1; Secure", "b=2; HttpOnly; SameSite=Strict"])
        self.assertEqual([c["name"] for c in cookies], ["a", "b"])
        self.assertEqual(cookies[1]["samesite"], "Strict")


class TechHintTests(unittest.TestCase):
    def test_hints_extracted(self):
        hints = wc.tech_hints({"Server": "nginx/1.25",
                               "X-Powered-By": "PHP/8.2",
                               "Content-Type": "text/html"})
        self.assertEqual(hints["server"], "nginx/1.25")
        self.assertEqual(hints["x_powered_by"], "PHP/8.2")
        self.assertNotIn("content-type", hints)


class _FixtureHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Set-Cookie", "session=abc; Secure; HttpOnly; SameSite=Lax")
            self.end_headers()
            self.wfile.write(b"<html>ok</html>")
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/")
            self.end_headers()
        elif self.path == "/robots.txt":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"User-agent: *\n")
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, *args):
        pass


class LocalServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), _FixtureHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def base(self):
        return f"http://127.0.0.1:{self.port}"

    def test_check_local_server(self):
        report = wc.check(self.base() + "/")
        self.assertEqual(report["status"], 200)
        self.assertGreaterEqual(report["response_time_ms"], 0)
        by_name = {f["header"]: f for f in report["security_headers"]}
        self.assertTrue(by_name["x-content-type-options"]["present"])
        self.assertFalse(by_name["content-security-policy"]["present"])
        self.assertEqual(report["cookies"][0]["name"], "session")
        self.assertTrue(report["cookies"][0]["secure"])
        self.assertIsNone(report["tls"])  # plain http
        self.assertTrue(report["well_known"]["robots.txt"]["exists"])
        self.assertFalse(report["well_known"]["sitemap.xml"]["exists"])

    def test_redirect_chain_recorded(self):
        report = wc.check(self.base() + "/redir")
        self.assertEqual(report["status"], 200)
        self.assertEqual(len(report["redirect_chain"]), 1)
        self.assertEqual(report["redirect_chain"][0]["status"], 302)
        self.assertTrue(report["final_url"].endswith("/"))


if __name__ == "__main__":
    unittest.main()
