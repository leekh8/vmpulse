"""vcenter_inventory의 순수 함수 단위 테스트 (의존성 0, 네트워크 불필요).

assess_health / summarize 등 vCenter 접속 없이 검증 가능한 함수만 다룬다.

    python -m unittest test_inventory -v
"""
import csv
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


class _OpenerCase(unittest.TestCase):
    ctx = ssl.create_default_context()

    def _patch(self, routes: dict) -> _FakeOpener:
        fake = _FakeOpener(routes)
        p = mock.patch.object(vi.request, "build_opener", return_value=fake)
        p.start()
        self.addCleanup(p.stop)
        return fake


class TestRequests(_OpenerCase):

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


# GET /api/vcenter/vm/{vm}/tools 응답(Vm_Tools_Info). 키 구성은 공식 문서 예시 그대로다:
# https://developer.broadcom.com/xapis/vsphere-automation-api/8.0.3/vcenter/data-structures/Vm_Tools_Info/
def _tools_body(run_state: str = "RUNNING", version_status: str | None = "CURRENT") -> bytes:
    info = {
        "auto_update_supported": False,
        "install_attempt_count": 0,
        "error": {},
        "version_number": 12416,
        "version": "12.4.0",
        "upgrade_policy": "MANUAL",
        "version_status": version_status,
        "install_type": "OPEN_VM_TOOLS",
        "run_state": run_state,
    }
    if version_status is None:
        del info["version_status"]   # 선택 필드: 서버가 모르면 빠진다
    return json.dumps(info).encode()


class TestAssessTools(unittest.TestCase):
    def test_powered_off_and_suspended_not_applicable(self) -> None:
        for ps in ("POWERED_OFF", "SUSPENDED", ""):
            self.assertEqual(vi.assess_tools(ps, "RUNNING", "CURRENT"), "N/A")

    def test_running_current_is_ok(self) -> None:
        for rs in ("RUNNING", "EXECUTING_SCRIPTS"):
            for vs in ("CURRENT", "UNMANAGED", "SUPPORTED_NEW", ""):
                self.assertEqual(vi.assess_tools("POWERED_ON", rs, vs), "OK")

    def test_not_running(self) -> None:
        self.assertEqual(vi.assess_tools("POWERED_ON", "NOT_RUNNING", "CURRENT"),
                         "TOOLS_NOT_RUNNING")

    def test_not_installed_wins_over_run_state(self) -> None:
        self.assertEqual(vi.assess_tools("POWERED_ON", "NOT_RUNNING", "NOT_INSTALLED"),
                         "TOOLS_NOT_INSTALLED")

    def test_outdated_and_unsupported(self) -> None:
        self.assertEqual(vi.assess_tools("POWERED_ON", "RUNNING", "SUPPORTED_OLD"), "TOOLS_OUTDATED")
        for vs in ("TOO_OLD_UNSUPPORTED", "TOO_NEW", "BLACKLISTED"):
            self.assertEqual(vi.assess_tools("POWERED_ON", "RUNNING", vs), "TOOLS_UNSUPPORTED")

    def test_unknown_values_are_not_ok(self) -> None:
        self.assertEqual(vi.assess_tools("POWERED_ON", "", ""), "UNKNOWN")
        self.assertEqual(vi.assess_tools("POWERED_ON", "SOMETHING_NEW", "CURRENT"), "UNKNOWN")
        self.assertEqual(vi.assess_tools("POWERED_ON", "RUNNING", "SOMETHING_NEW"), "UNKNOWN")
        self.assertEqual(vi.assess_tools("POWERED_ON", "NOT_RUNNING", "SOMETHING_NEW"), "UNKNOWN")


class TestToolsCollection(_OpenerCase):
    _LIST = json.dumps([
        {"vm": "vm-1", "name": "web", "power_state": "POWERED_ON", "cpu_count": 2, "memory_size_MiB": 4096},
        {"vm": "vm-2", "name": "db", "power_state": "POWERED_ON", "cpu_count": 4, "memory_size_MiB": 8192},
        {"vm": "vm-3", "name": "off", "power_state": "POWERED_OFF", "cpu_count": 1, "memory_size_MiB": 1024},
    ]).encode()

    def test_tools_columns_and_verdicts(self) -> None:
        fake = self._patch({
            "/api/vcenter/vm": self._LIST,
            "/vm-1/tools": _tools_body("RUNNING", "SUPPORTED_OLD"),
            "/vm-2/tools": _tools_body("NOT_RUNNING", None),
        })
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, False, True)
        got = [(r["tools_run_state"], r["tools_version_status"], r["tools_health"]) for r in recs]
        self.assertEqual(got, [("RUNNING", "SUPPORTED_OLD", "TOOLS_OUTDATED"),
                               ("NOT_RUNNING", "", "TOOLS_NOT_RUNNING"),
                               ("", "", "N/A")])
        # 꺼진 VM은 조회하지 않는다.
        urls = [c[1] for c in fake.calls]
        self.assertFalse(any(u.endswith("/vm-3/tools") for u in urls))
        self.assertEqual(sum(u.endswith("/tools") for u in urls), 2)
        self.assertEqual(vi.summarize(recs, "tools_health"),
                         "N/A=1  TOOLS_NOT_RUNNING=1  TOOLS_OUTDATED=1")

    def test_tools_failure_isolated_to_one_vm(self) -> None:
        self._patch({
            "/api/vcenter/vm": self._LIST,
            "/vm-1/tools": error.HTTPError("https://vcenter.example.com/x", 404, "nf", {}, None),
            "/vm-2/tools": _tools_body("RUNNING", "CURRENT"),
        })
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, False, True)
        self.assertEqual([r["tools_health"] for r in recs], ["UNKNOWN", "OK", "N/A"])

    def test_tools_bad_shapes_are_unknown(self) -> None:
        for body in (b"[]", b'{"run_state": 3}', b"not json", b'"RUNNING"',
                     b'{"version_status": "NOT_INSTALLED"}',
                     b'{"run_state": "RUNNING", "version_status": 5}'):
            self._patch({"/tools": body})
            self.assertEqual(vi._tools_info("vcenter.example.com", "vm-1", "tok", self.ctx), ("", ""))

    def test_null_version_status_is_allowed(self) -> None:
        self._patch({"/tools": b'{"run_state": "RUNNING", "version_status": null}'})
        self.assertEqual(vi._tools_info("vcenter.example.com", "vm-1", "tok", self.ctx),
                         ("RUNNING", ""))

    def test_missing_run_state_never_gives_verdict(self) -> None:
        self.assertEqual(vi.assess_tools("POWERED_ON", "", "NOT_INSTALLED"), "UNKNOWN")

    def test_unusable_vm_ids_skip_request(self) -> None:
        fake = self._patch({})
        for bad in ("", ".", "..", "vm-\ud800", None, 0, False):
            self.assertEqual(vi._tools_info("vcenter.example.com", bad, "tok", self.ctx), ("", ""))
            self.assertEqual(vi._guest_identity("vcenter.example.com", bad, "tok", self.ctx), ("", ""))
        self.assertEqual(fake.calls, [])

    def test_bad_vm_id_isolated_in_collect(self) -> None:
        body = json.dumps([
            {"vm": "vm-\ud800", "name": "bad", "power_state": "POWERED_ON"},
            {"vm": "vm-2", "name": "ok", "power_state": "POWERED_ON"},
        ]).encode()
        self._patch({"/api/vcenter/vm": body, "/vm-2/tools": _tools_body()})
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, False, True)
        self.assertEqual([r["tools_health"] for r in recs], ["UNKNOWN", "OK"])
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv(recs, path)   # 서로게이트가 있어도 파일 끝까지 쓴다
            with open(path, encoding="utf-8-sig", newline="") as f:
                rows = list(csv.reader(f))
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1][0], "vm-\\ud800")

    def test_tools_request_uses_timeout(self) -> None:
        fake = self._patch({"/tools": _tools_body()})
        vi._tools_info("vcenter.example.com", "vm-1", "tok", self.ctx)
        self.assertEqual(fake.calls[0], ("GET", "https://vcenter.example.com/api/vcenter/vm/vm-1/tools",
                                         vi.DEFAULT_TIMEOUT))

    def test_tools_quotes_vm_id(self) -> None:
        fake = self._patch({"/tools": _tools_body()})
        self.assertEqual(vi._tools_info("vcenter.example.com", "../x?y", "tok", self.ctx),
                         ("RUNNING", "CURRENT"))
        self.assertTrue(fake.calls[0][1].endswith("/api/vcenter/vm/..%2Fx%3Fy/tools"))

    def test_without_flag_no_tools_requests_but_same_columns(self) -> None:
        fake = self._patch({"/api/vcenter/vm": self._LIST})
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, False)
        self.assertEqual(len(fake.calls), 1)
        self.assertEqual({r["tools_health"] for r in recs}, {""})
        self.assertIn("tools_run_state", recs[0])
        self.assertEqual(vi.summarize(recs, "tools_health"), "")

    def test_csv_has_tools_columns_and_escapes_values(self) -> None:
        self._patch({"/api/vcenter/vm": self._LIST,
                     "/vm-1/tools": _tools_body("RUNNING", "CURRENT"),
                     "/vm-2/tools": _tools_body("=cmd()", "CURRENT")})
        recs = vi.collect_vms("vcenter.example.com", "tok", self.ctx, False, True)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv(recs, path)
            with open(path, encoding="utf-8-sig", newline="") as f:
                rows = list(csv.reader(f))
        self.assertEqual(rows[0][-3:], ["tools_run_state", "tools_version_status", "tools_health"])
        self.assertEqual(rows[1][-3:], ["RUNNING", "CURRENT", "OK"])
        # 서버가 준 문서 밖 값은 판정 UNKNOWN, CSV에서는 수식으로 실행되지 않는다.
        self.assertEqual(rows[2][-3:], ["'=cmd()", "CURRENT", "UNKNOWN"])
        self.assertEqual(rows[3][-3:], ["", "", "N/A"])

    def test_main_tools_flag_reaches_collect_and_prints_summary(self) -> None:
        self._patch({"/api/session": json.dumps("tok").encode(),
                     "/api/vcenter/vm": self._LIST,
                     "/tools": _tools_body("RUNNING", "CURRENT")})
        cfg = ("vcenter.example.com", "u", "p", False, None)
        with mock.patch.object(vi, "load_config", return_value=cfg), \
             mock.patch("sys.argv", ["vcenter_inventory.py", "--tools"]), \
             mock.patch("sys.stderr", io.StringIO()), \
             mock.patch("sys.stdout", io.StringIO()) as out:
            vi.main()
        self.assertIn("Tools  |  N/A=1  OK=2", out.getvalue())

    def test_table_prints_tools_summary_line(self) -> None:
        recs = [{"name": "a", "power_state": "POWERED_ON", "health": "running", "ip_address": "",
                 "vm_id": "vm-1", "tools_health": "OK"}]
        with mock.patch("sys.stdout", io.StringIO()) as out:
            vi.print_table(recs)
        self.assertIn("Tools  |  OK=1", out.getvalue())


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
