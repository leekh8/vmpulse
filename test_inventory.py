"""vcenter_inventory의 순수 함수 단위 테스트 (의존성 0, 네트워크 불필요).

assess_health / summarize 등 vCenter 접속 없이 검증 가능한 함수만 다룬다.

    python -m unittest test_inventory -v
"""
import io
import json
import os
import ssl
import tempfile
import unittest
from unittest import mock
from urllib import error, request

import vcenter_inventory as vi
from vcenter_inventory import assess_health, summarize, write_csv, load_env, csv_safe


class TestAssessHealth(unittest.TestCase):
    def test_powered_on_is_running(self) -> None:
        self.assertEqual(assess_health("POWERED_ON"), "running")

    def test_powered_off_is_stopped(self) -> None:
        self.assertEqual(assess_health("POWERED_OFF"), "stopped")

    def test_suspended_is_suspended(self) -> None:
        self.assertEqual(assess_health("SUSPENDED"), "suspended")

    def test_unknown_value_is_unknown(self) -> None:
        self.assertEqual(assess_health("WHATEVER"), "unknown")

    def test_empty_value_is_unknown(self) -> None:
        self.assertEqual(assess_health(""), "unknown")


class TestSummarize(unittest.TestCase):
    def test_empty_list_is_empty_string(self) -> None:
        self.assertEqual(summarize([]), "")

    def test_counts_grouped_and_sorted(self) -> None:
        records = [
            {"health": "running"},
            {"health": "running"},
            {"health": "stopped"},
        ]
        # 알파벳 정렬(running 앞에 r... stopped) — sorted by key
        self.assertEqual(summarize(records), "running=2  stopped=1")

    def test_single_record(self) -> None:
        self.assertEqual(summarize([{"health": "unknown"}]), "unknown=1")


class TestWriteCsv(unittest.TestCase):
    def test_writes_header_and_rows(self) -> None:
        records = [{"vm_id": "vm-1", "name": "db", "health": "running"}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv(records, path)
            with open(path, encoding="utf-8-sig") as f:
                content = f.read()
        self.assertIn("vm_id,name,health", content)
        self.assertIn("vm-1", content)

    def test_empty_records_writes_no_file(self) -> None:
        # 빈 결과면 파일을 만들지 않는다(호출부가 '미저장'을 안내) — 거짓 저장 메시지 방지.
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv([], path)
            self.assertFalse(os.path.exists(path))


class TestLoadEnv(unittest.TestCase):
    def test_parses_and_skips_comments_and_blanks(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, ".env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("# comment\n\nVMPULSE_TEST_KEY=hello\nNO_EQUALS_LINE\n")
            try:
                load_env(path)
                self.assertEqual(os.environ.get("VMPULSE_TEST_KEY"), "hello")
                self.assertNotIn("NO_EQUALS_LINE", os.environ)
            finally:
                os.environ.pop("VMPULSE_TEST_KEY", None)

    def test_setdefault_does_not_override_existing(self) -> None:
        os.environ["VMPULSE_TEST_EXISTING"] = "original"
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, ".env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("VMPULSE_TEST_EXISTING=changed\n")
            try:
                load_env(path)
                self.assertEqual(os.environ.get("VMPULSE_TEST_EXISTING"), "original")
            finally:
                os.environ.pop("VMPULSE_TEST_EXISTING", None)

    def test_missing_file_is_noop(self) -> None:
        load_env("definitely_nonexistent_file.env")  # 예외 없이 조용히 통과해야 함

    def test_strips_matching_quotes_and_skips_empty_key(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, ".env")
            with open(path, "w", encoding="utf-8") as f:
                f.write('VMPULSE_TEST_Q1="p@ss word"\nVMPULSE_TEST_Q2=\'x#y\'\n=orphan\n')
            try:
                load_env(path)
                self.assertEqual(os.environ.get("VMPULSE_TEST_Q1"), "p@ss word")
                self.assertEqual(os.environ.get("VMPULSE_TEST_Q2"), "x#y")
            finally:
                os.environ.pop("VMPULSE_TEST_Q1", None)
                os.environ.pop("VMPULSE_TEST_Q2", None)


class TestCsvInjection(unittest.TestCase):
    def test_formula_prefixes_are_escaped(self) -> None:
        for bad in ("=1+1", "+cmd", "-2+3", "@SUM(A1)", "\tx", "\rx", "  =HYPERLINK(1)"):
            self.assertEqual(csv_safe(bad), "'" + bad)

    def test_plain_values_untouched(self) -> None:
        self.assertEqual(csv_safe("db-prod-01"), "db-prod-01")
        self.assertEqual(csv_safe(4), 4)
        self.assertEqual(csv_safe(""), "")

    def test_write_csv_escapes_cells(self) -> None:
        records = [{"vm_id": "vm-1", "name": '=HYPERLINK("http://example.com")', "cpu": 2}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv(records, path)
            with open(path, encoding="utf-8-sig") as f:
                content = f.read()
        self.assertIn("'=HYPERLINK", content)
        self.assertNotIn(",=HYPERLINK", content)


def _env(**kw: str) -> dict:
    base = {"VCENTER_HOST": "vcenter.example.com", "VCENTER_USER": "u", "VCENTER_PASSWORD": "p"}
    base.update(kw)
    return base


class TestLoadConfig(unittest.TestCase):
    def _load(self, env: dict) -> tuple:
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(vi, "load_env"):
            return vi.load_config()

    def test_tls_verification_on_by_default(self) -> None:
        self.assertFalse(self._load(_env())[3])

    def test_insecure_requires_explicit_opt_in(self) -> None:
        self.assertTrue(self._load(_env(VCENTER_INSECURE="true"))[3])
        self.assertFalse(self._load(_env(VCENTER_INSECURE="false"))[3])

    def test_valid_hosts_accepted(self) -> None:
        for h in ("vcenter.example.com", "192.0.2.10", "192.0.2.10:8443", "[2001:db8::1]"):
            self.assertEqual(self._load(_env(VCENTER_HOST=h))[0], h)

    def test_invalid_hosts_rejected(self) -> None:
        for h in ("https://vcenter.example.com", "user@vcenter.example.com",
                  "vcenter.example.com/x", "vcenter.example.com?a=1", "a b"):
            with self.assertRaises(SystemExit):
                self._load(_env(VCENTER_HOST=h))

    def test_missing_ca_file_rejected(self) -> None:
        with self.assertRaises(SystemExit):
            self._load(_env(VCENTER_CA_FILE="definitely_missing_ca.pem"))


class TestSslContext(unittest.TestCase):
    def test_default_verifies(self) -> None:
        ctx = vi._ssl_context(False)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_insecure_disables(self) -> None:
        self.assertEqual(vi._ssl_context(True).verify_mode, ssl.CERT_NONE)


class TestNoRedirect(unittest.TestCase):
    def test_redirect_raises_instead_of_forwarding_credentials(self) -> None:
        req = request.Request("https://vcenter.example.com/api/session", method="POST",
                              headers={"Authorization": "Basic eA=="})
        with self.assertRaises(error.HTTPError):
            vi._NoRedirect().redirect_request(req, io.BytesIO(), 302, "Found", {},
                                              "https://attacker.example.net/")


class TestNoRedirectEndToEnd(unittest.TestCase):
    """실제 opener 경로로 302를 받았을 때 두 번째 요청이 나가지 않는지 로컬 HTTP 서버로 확인."""

    def test_second_request_never_sent(self) -> None:
        import http.server
        import threading

        seen: list = []

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                seen.append((self.path, self.headers.get("vmware-api-session-id")))
                self.send_response(302)
                self.send_header("Location", "/stolen")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *a) -> None:
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            req = request.Request(f"http://127.0.0.1:{srv.server_port}/api/vcenter/vm",
                                  headers={"vmware-api-session-id": "tok"})
            with self.assertRaises(error.HTTPError) as cm:
                vi._open(req, ssl.create_default_context(), timeout=5)
            self.assertEqual(cm.exception.code, 302)
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual([p for p, _ in seen], ["/api/vcenter/vm"])


class _Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _FakeOpener:
    """build_opener 대체. 경로별 응답(bytes 또는 예외)을 돌려주고 받은 요청을 기록한다."""

    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.calls: list = []

    def open(self, req, timeout=None):
        self.calls.append((req.get_method(), req.full_url, timeout))
        for key, val in self.routes.items():
            if req.full_url.endswith(key):
                if isinstance(val, BaseException):
                    raise val
                return _Resp(val)
        raise AssertionError(f"unexpected url {req.full_url}")


class TestRequests(unittest.TestCase):
    ctx = ssl.create_default_context()

    def _patch(self, routes: dict) -> _FakeOpener:
        fake = _FakeOpener(routes)
        p = mock.patch.object(vi.request, "build_opener", return_value=fake)
        p.start()
        self.addCleanup(p.stop)
        return fake

    def test_requests_use_timeout(self) -> None:
        fake = self._patch({"/api/session": json.dumps("tok").encode()})
        self.assertEqual(vi.login("vcenter.example.com", "u", "p", self.ctx), "tok")
        self.assertEqual(fake.calls[0][2], vi.DEFAULT_TIMEOUT)

    def test_login_rejects_non_string_token(self) -> None:
        self._patch({"/api/session": b'{"value": "tok"}'})
        with self.assertRaises(ValueError):
            vi.login("vcenter.example.com", "u", "p", self.ctx)

    def test_collect_rejects_non_list(self) -> None:
        self._patch({"/api/vcenter/vm": b'{"value": []}'})
        with self.assertRaises(ValueError):
            vi.collect_vms("vcenter.example.com", "tok", self.ctx, False)

    def test_guest_identity_failure_skips_only_that_vm(self) -> None:
        fake = self._patch({
            "/api/vcenter/vm": b'[{"vm": "vm-1", "name": "a", "power_state": "POWERED_ON"}]',
            "/guest/identity": TimeoutError("read timed out"),
        })
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, True)
        self.assertEqual((recs[0]["ip_address"], recs[0]["guest_hostname"]), ("", ""))
        self.assertTrue(fake.calls[1][1].endswith("/api/vcenter/vm/vm-1/guest/identity"))

    def test_guest_identity_quotes_vm_id(self) -> None:
        fake = self._patch({"/guest/identity": b'{"ip_address": "192.0.2.5", "host_name": "h"}'})
        self.assertEqual(vi._guest_identity("vcenter.example.com", "../x?y", "tok", self.ctx),
                         ("192.0.2.5", "h"))
        self.assertIn("/api/vcenter/vm/..%2Fx%3Fy/guest/identity", fake.calls[0][1])


class TestMainSession(unittest.TestCase):
    def _run(self, collect_side_effect) -> mock.MagicMock:
        cfg = ("vcenter.example.com", "u", "p", False, None)
        with mock.patch.object(vi, "load_config", return_value=cfg), \
             mock.patch.object(vi, "login", return_value="tok"), \
             mock.patch.object(vi, "collect_vms", side_effect=collect_side_effect), \
             mock.patch.object(vi, "logout") as lo, \
             mock.patch.object(vi, "print_table"), \
             mock.patch("sys.argv", ["vcenter_inventory.py"]), \
             mock.patch("sys.stderr", io.StringIO()):
            try:
                vi.main()
            except SystemExit:
                pass
        return lo

    def test_logout_after_success(self) -> None:
        self._run(lambda *a: []).assert_called_once()

    def test_logout_after_failure_and_clean_exit(self) -> None:
        for exc in (TimeoutError("t"), ValueError("bad"), ConnectionResetError("r")):
            self._run(exc).assert_called_once()

    def test_transport_error_exits_with_message(self) -> None:
        cfg = ("vcenter.example.com", "u", "p", False, None)
        with mock.patch.object(vi, "load_config", return_value=cfg), \
             mock.patch.object(vi, "login", side_effect=TimeoutError("t")), \
             mock.patch("sys.argv", ["vcenter_inventory.py"]), \
             mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                vi.main()
        self.assertIn("TimeoutError", str(cm.exception.code))


if __name__ == "__main__":
    unittest.main()
