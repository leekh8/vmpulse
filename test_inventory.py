"""vcenter_inventory의 순수 함수 단위 테스트 (의존성 0, 네트워크 불필요).

assess_health / summarize 등 vCenter 접속 없이 검증 가능한 함수만 다룬다.

    python -m unittest test_inventory -v
"""
import argparse
import csv
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any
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


class TestTerminalOutputSanitized(unittest.TestCase):
    """서버가 정한 값(VM 이름, 상태 줄 등)의 제어문자가 터미널에 그대로 나가지 않는다."""

    def test_table_replaces_escape_sequences(self) -> None:
        recs = [{"vm_id": "vm-1", "name": "evil\x1b]0;pwn\x07\x1b[2J", "power_state": "POWERED_ON",
                 "health": "running", "ip_address": "192.0.2.5\n", "tools_health": ""}]
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            vi.print_table(recs)
        self.assertNotIn("\x1b", out.getvalue())
        self.assertNotIn("\x07", out.getvalue())
        self.assertIn("evil?]0;pwn??[2J", out.getvalue())

    def test_table_sorts_null_names(self) -> None:
        recs = [{"vm_id": "vm-1", "name": None, "power_state": "POWERED_ON", "health": "running"},
                {"vm_id": "vm-2", "name": "b", "power_state": "POWERED_ON", "health": "running"}]
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            vi.print_table(recs)
        self.assertNotIn("None", out.getvalue())
        self.assertIn("총 2대", out.getvalue())

    def test_http_reason_is_sanitized(self) -> None:
        err = error.HTTPError("https://vcenter.example.com/api/session", 503,
                              "Busy\x1b[31mRED", None, None)
        args = argparse.Namespace(details=False, tools=False)
        with mock.patch.object(vi, "login", side_effect=err), \
             mock.patch("sys.stderr", io.StringIO()), \
             self.assertRaises(SystemExit) as cm:
            vi._collect_one("vcenter.example.com", "u", "p", False, None, args, api="rest")
        self.assertNotIn("\x1b", str(cm.exception.code))
        self.assertIn("Busy?[31mRED", str(cm.exception.code))

    def test_password_echoed_by_server_is_masked(self) -> None:
        err = error.HTTPError("https://vcenter.example.com/api/session", 400,
                              "bad user u pass S3cr3t!pw", None, None)
        args = argparse.Namespace(details=False, tools=False)
        with mock.patch.object(vi, "login", side_effect=err), \
             mock.patch("sys.stderr", io.StringIO()), \
             self.assertRaises(SystemExit) as cm:
            vi._collect_one("vcenter.example.com", "u", "S3cr3t!pw", False, None, args, api="rest")
        self.assertNotIn("S3cr3t!pw", str(cm.exception.code))
        self.assertIn("pass ***", str(cm.exception.code))

    def test_password_with_control_char_is_masked(self) -> None:
        err = error.HTTPError("https://vcenter.example.com/api/session", 400,
                              "pass Ab\tcd-9", None, None)
        args = argparse.Namespace(details=False, tools=False)
        with mock.patch.object(vi, "login", side_effect=err), \
             mock.patch("sys.stderr", io.StringIO()), \
             self.assertRaises(SystemExit) as cm:
            vi._collect_one("vcenter.example.com", "u", "Ab\tcd-9", False, None, args, api="rest")
        self.assertNotIn("cd-9", str(cm.exception.code))
        self.assertIn("pass ***", str(cm.exception.code))

    def test_transport_error_text_is_sanitized(self) -> None:
        args = argparse.Namespace(details=False, tools=False)
        with mock.patch.object(vi, "login", side_effect=ValueError("bad\x1b[2Jbody")), \
             mock.patch("sys.stderr", io.StringIO()), \
             self.assertRaises(SystemExit) as cm:
            vi._collect_one("vcenter.example.com", "u", "p", False, None, args, api="rest")
        self.assertNotIn("\x1b", str(cm.exception.code))


class TestAtomicCsv(unittest.TestCase):
    def test_failure_keeps_previous_file_and_leaves_no_temp(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv([{"vm_id": "vm-1", "name": "old"}], path)
            with mock.patch.object(vi.csv.DictWriter, "writerows", side_effect=OSError("disk full")), \
                 self.assertRaises(OSError):
                write_csv([{"vm_id": "vm-2", "name": "new"}], path)
            with open(path, encoding="utf-8-sig") as f:
                self.assertIn("old", f.read())
            self.assertEqual(os.listdir(d), ["out.csv"])

    def test_overwrite_replaces_content(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv([{"vm_id": "vm-1", "name": "old"}], path)
            write_csv([{"vm_id": "vm-2", "name": "new"}], path)
            with open(path, encoding="utf-8-sig") as f:
                text = f.read()
        self.assertIn("new", text)
        self.assertNotIn("old", text)

    @unittest.skipUnless(os.name == "posix", "POSIX 권한 비트")
    def test_file_is_owner_only(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv([{"vm_id": "vm-1"}], path)
            self.assertEqual(os.stat(path).st_mode & 0o077, 0)

    def test_columns_are_union_and_null_is_blank(self) -> None:
        recs = [{"vm_id": "vm-1", "name": None}, {"vm_id": "vm-2", "name": "b", "extra": "x"}]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            write_csv(recs, path)
            with open(path, encoding="utf-8-sig", newline="") as f:
                rows = list(csv.DictReader(f))
        self.assertEqual(rows[0], {"vm_id": "vm-1", "name": "", "extra": ""})
        self.assertEqual(rows[1]["extra"], "x")


class TestDiffInventory(unittest.TestCase):
    PREV = [
        {"vcenter": "vc.example.test", "vm_id": "vm-1", "name": "'=x()", "power_state": "POWERED_ON",
         "health": "running", "cpu": "2", "memory_mib": "1024", "tools_health": "OK"},
        {"vcenter": "vc.example.test", "vm_id": "vm-2", "name": "b", "power_state": "POWERED_ON",
         "health": "running", "cpu": "1", "memory_mib": "512", "tools_health": ""},
    ]

    def _cur(self, **over: Any) -> dict:
        rec = {"vcenter": "vc.example.test", "vm_id": "vm-1", "name": "=x()",
               "power_state": "POWERED_ON", "health": "running", "cpu": 2, "memory_mib": 1024,
               "tools_health": "OK"}
        rec.update(over)
        return rec

    def test_same_values_in_csv_form_are_not_changes(self) -> None:
        # 수식 이스케이프된 이름, 문자열 "2" 와 정수 2 는 같은 값이다.
        d = vi.diff_inventory(self.PREV[:1], True, [self._cur()])
        self.assertEqual((d["added"], d["removed"], d["changed"]), ([], [], []))

    def test_changes_added_removed(self) -> None:
        d = vi.diff_inventory(self.PREV, True,
                              [self._cur(cpu=4, tools_health="TOOLS_OUTDATED"),
                               self._cur(vm_id="vm-3", name="c")])
        self.assertEqual([(c["field"], c["before"], c["after"]) for c in d["changed"]],
                         [("cpu", "2", "4"), ("tools_health", "OK", "TOOLS_OUTDATED")])
        self.assertEqual([a["vm_id"] for a in d["added"]], ["vm-3"])
        self.assertEqual([r["vm_id"] for r in d["removed"]], ["vm-2"])

    def test_old_csv_with_several_vcenters_is_refused(self) -> None:
        prev = [{k: v for k, v in self.PREV[0].items() if k != "vcenter"}]
        with self.assertRaises(ValueError):
            vi.diff_inventory(prev, False, [self._cur(), self._cur(vcenter="vc2.example.test")])

    def test_old_csv_refused_when_several_targets_even_if_one_answered(self) -> None:
        prev = [{k: v for k, v in self.PREV[0].items() if k != "vcenter"}]
        with self.assertRaises(ValueError):
            vi.diff_inventory(prev, False, [self._cur()], several_targets=True)

    def test_reads_back_long_fields(self) -> None:
        long_name = "n" * 200_000   # csv 모듈 기본 칸 한도(131072)보다 길다
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "last.csv")
            write_csv([self._cur(name=long_name)], path)
            rows, has_vc = vi.read_previous_csv(path)
        self.assertEqual(rows[0]["name"], long_name)
        self.assertTrue(has_vc)
        self.assertEqual(csv.field_size_limit(), 131072)   # 전역 한도는 되돌린다

    def test_tools_health_ignored_when_one_side_ran_without_tools(self) -> None:
        d = vi.diff_inventory(self.PREV[:1], True, [self._cur(tools_health="")])
        self.assertEqual(d["changed"], [])

    def test_same_vm_id_on_two_vcenters_is_two_vms(self) -> None:
        d = vi.diff_inventory(self.PREV[:1], True, [self._cur(), self._cur(vcenter="vc2.example.test")])
        self.assertEqual([(a["vcenter"], a["vm_id"]) for a in d["added"]],
                         [("vc2.example.test", "vm-1")])

    def test_old_csv_without_vcenter_matches_by_vm_id(self) -> None:
        prev = [{k: v for k, v in self.PREV[0].items() if k != "vcenter"}]
        d = vi.diff_inventory(prev, False, [self._cur()])
        self.assertEqual((d["added"], d["removed"], d["changed"]), ([], [], []))

    def test_removed_suppressed_after_partial_failure(self) -> None:
        d = vi.diff_inventory(self.PREV, True, [self._cur()], report_removed=False)
        self.assertEqual(d["removed"], [])
        self.assertTrue(d["removed_skipped"])

    def test_print_diff_sanitizes(self) -> None:
        d = vi.diff_inventory([], True, [self._cur(vm_id="vm-9", name="a\x1b[2J")])
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            vi.print_diff(d, "last.csv")
        self.assertNotIn("\x1b", out.getvalue())
        self.assertIn("+ [vc.example.test] vm-9  a?[2J", out.getvalue())


class TestFindIssues(unittest.TestCase):
    def test_issue_rules(self) -> None:
        recs = [
            {"health": "running", "tools_health": "OK"},
            {"health": "stopped", "tools_health": "N/A"},
            {"health": "running", "tools_health": ""},
            {"health": "unknown", "tools_health": ""},
            {"health": "running", "tools_health": "TOOLS_OUTDATED"},
            {"health": "running", "tools_health": "UNKNOWN"},
        ]
        self.assertEqual(vi.find_issues(recs), recs[3:])

    def test_target_failure_beats_issue_exit_code(self) -> None:
        def fake_collect(host, *a, **kw):
            if host == "bad.example.test":
                sys.exit("접속 실패")
            return [{"vm_id": "vm-1", "name": "a", "health": "unknown", "tools_health": ""}]

        with tempfile.TemporaryDirectory() as d:
            argv = []
            for name, host in (("ok.env", "vc.example.test"), ("bad.env", "bad.example.test")):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(f"VCENTER_HOST={host}\nVCENTER_USER=u\nVCENTER_PASSWORD=p\n")
                argv += ["--env", os.path.join(d, name)]
            with mock.patch.object(vi, "_collect_one", side_effect=fake_collect), \
                 mock.patch("sys.argv", ["vcenter_inventory.py", *argv, "--fail-on-issues"]), \
                 mock.patch("sys.stdout", io.StringIO()), mock.patch("sys.stderr", io.StringIO()), \
                 self.assertRaises(SystemExit) as cm:
                vi.main()
        self.assertIn("1대 실패", str(cm.exception.code))   # 문자열 = 종료 코드 1


class TestDiffBaselineOnPartialFailure(unittest.TestCase):
    def test_baseline_kept_when_a_target_fails(self) -> None:
        def fake_collect(host, *a, **kw):
            if host == "bad.example.test":
                sys.exit("접속 실패")
            return [{"vm_id": "vm-1", "name": "a", "power_state": "POWERED_ON", "health": "running"}]

        with tempfile.TemporaryDirectory() as d:
            base = os.path.join(d, "last.csv")
            write_csv([{"vcenter": "bad.example.test", "vm_id": "vm-7", "name": "keep"}], base)
            argv = []
            for name, host in (("ok.env", "vc.example.test"), ("bad.env", "bad.example.test")):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(f"VCENTER_HOST={host}\nVCENTER_USER=u\nVCENTER_PASSWORD=p\n")
                argv += ["--env", os.path.join(d, name)]
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(vi, "_collect_one", side_effect=fake_collect), \
                 mock.patch("sys.argv", ["vcenter_inventory.py", *argv, "--diff", base, "--csv", base]), \
                 mock.patch("sys.stdout", out), mock.patch("sys.stderr", err), \
                 self.assertRaises(SystemExit):
                vi.main()
            with open(base, encoding="utf-8-sig") as f:
                self.assertIn("keep", f.read())
        self.assertIn("덮어쓰지 않습니다", err.getvalue())
        self.assertIn("삭제 0대", out.getvalue())
        self.assertIn("삭제 판정은 생략", out.getvalue())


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


class TestEnvPermissionWarning(unittest.TestCase):
    def test_mode_bits(self) -> None:
        self.assertFalse(vi._mode_is_shared(0o100600))
        self.assertFalse(vi._mode_is_shared(0o100400))
        self.assertTrue(vi._mode_is_shared(0o100640))
        self.assertTrue(vi._mode_is_shared(0o100604))

    @unittest.skipUnless(os.name == "posix", "POSIX 권한 비트")
    def test_warns_only_for_shared_file_with_password(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("VCENTER_HOST=vc.example.test\nVCENTER_PASSWORD=x\n")
            os.chmod(path, 0o644)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                vi.read_env(path)
            self.assertIn("chmod 600", err.getvalue())
            self.assertNotIn("=x", err.getvalue())
            os.chmod(path, 0o600)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                vi.read_env(path)
            self.assertEqual(err.getvalue(), "")

    @unittest.skipUnless(os.name == "posix", "POSIX 권한 비트")
    def test_no_warning_without_password(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.env")
            with open(path, "w", encoding="utf-8") as f:
                f.write("VCENTER_HOST=vc.example.test\n")
            os.chmod(path, 0o644)
            err = io.StringIO()
            with mock.patch("sys.stderr", err):
                vi.read_env(path)
            self.assertEqual(err.getvalue(), "")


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

    def test_oversized_json_response_is_refused(self) -> None:
        self._patch({"/api/vcenter/vm": b"[" + b" " * 64 + b"]"})
        with mock.patch.object(vi, "MAX_JSON_RESPONSE", 32), self.assertRaises(ValueError):
            vi.collect_vms("vcenter.example.com", "tok", self.ctx, False)

    def test_json_response_read_is_bounded(self) -> None:
        sizes = []

        class _Bounded(_Resp):
            def read(self, n=-1):
                sizes.append(n)
                return super().read(n)

        fake = self._patch({})
        fake.open = lambda req, timeout=None: _Bounded(b"[]")
        vi.collect_vms("vcenter.example.com", "tok", self.ctx, False)
        self.assertEqual(sizes, [vi.MAX_JSON_RESPONSE + 1])   # 전체를 읽은 뒤 재지 않는다

    def test_json_response_at_cap_is_read(self) -> None:
        body = b"[]" + b" " * 30
        self._patch({"/api/vcenter/vm": body})
        with mock.patch.object(vi, "MAX_JSON_RESPONSE", len(body)):
            self.assertEqual(vi.collect_vms("vcenter.example.com", "tok", self.ctx, False), [])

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
        self._patch({"/sdk": _sc_body("VirtualCenter"),
                     "/api/session": json.dumps("tok").encode(),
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
             mock.patch.object(vi, "retrieve_service_content", return_value=_VC_SC), \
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
             mock.patch.object(vi, "retrieve_service_content", return_value=_VC_SC), \
             mock.patch.object(vi, "login", side_effect=TimeoutError("t")), \
             mock.patch("sys.argv", ["vcenter_inventory.py"]), \
             mock.patch("sys.stderr", io.StringIO()):
            with self.assertRaises(SystemExit) as cm:
                vi.main()
        self.assertIn("TimeoutError", str(cm.exception.code))


# ---------------------------------------------------------------------------
# ESXi / vim25 SOAP 백엔드
#
# 응답 모양은 vSphere Web Services API 7.0 레퍼런스(WSDL 순서)와, 실제 ESXi 7.0.3에 인증 없이
# 보낸 RetrieveServiceContent, 세션 없는 DestroyView 의 Fault 응답 형태를 따른다.
# Login 성공, RetrievePropertiesEx 응답은 문서 기준 모의 응답이다(실기 로그인은 하지 않았다).
# ---------------------------------------------------------------------------
_SOAP_HEAD = ('<?xml version="1.0" encoding="UTF-8"?>\n'
              '<soapenv:Envelope xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/"\n'
              ' xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"\n'
              ' xmlns:xsd="http://www.w3.org/2001/XMLSchema"\n'
              ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n<soapenv:Body>\n')
_SOAP_TAIL = "\n</soapenv:Body>\n</soapenv:Envelope>"


def _soap(inner: str) -> bytes:
    return (_SOAP_HEAD + inner + _SOAP_TAIL).encode()


def _sc_body(api_type: str = "HostAgent") -> bytes:
    if api_type == "HostAgent":
        full, line = "VMware ESXi 7.0.3 build-20842708", "embeddedEsx"
    else:
        full, line = "VMware vCenter Server 7.0.3 build-20990077", "vpx"
    return _soap(
        '<RetrieveServiceContentResponse xmlns="urn:vim25"><returnval>'
        '<rootFolder type="Folder">ha-folder-root</rootFolder>'
        '<propertyCollector type="PropertyCollector">ha-property-collector</propertyCollector>'
        '<viewManager type="ViewManager">ViewManager</viewManager>'
        f'<about><name>x</name><fullName>{full}</fullName><vendor>VMware, Inc.</vendor>'
        f'<version>7.0.3</version><build>1</build><productLineId>{line}</productLineId>'
        f'<apiType>{api_type}</apiType><apiVersion>7.0.3.0</apiVersion></about>'
        '<sessionManager type="SessionManager">ha-sessionmgr</sessionManager>'
        '</returnval></RetrieveServiceContentResponse>')


_VC_SC = {"apiType": "VirtualCenter", "apiVersion": "7.0.3.0", "fullName": "vc",
          "rootFolder": None, "propertyCollector": None, "viewManager": None,
          "sessionManager": None}


def _fault(fault_type: str, message: str) -> bytes:
    return _soap(f'<soapenv:Fault><faultcode>ServerFaultCode</faultcode>'
                 f'<faultstring>{message}</faultstring><detail>'
                 f'<{fault_type}Fault xmlns="urn:vim25" xsi:type="{fault_type}"></{fault_type}Fault>'
                 '</detail></soapenv:Fault>')


def _vm_obj(moref: str, **props: str) -> str:
    names = {"name": "name", "power": "runtime.powerState", "cpu": "config.hardware.numCPU",
             "mem": "config.hardware.memoryMB", "ip": "guest.ipAddress", "host": "guest.hostName",
             "run": "guest.toolsRunningStatus", "ver": "guest.toolsVersionStatus2"}
    sets = "".join(f'<propSet><name>{names[k]}</name><val xsi:type="xsd:string">{v}</val></propSet>'
                   for k, v in props.items())
    return f'<objects><obj type="VirtualMachine">{moref}</obj>{sets}</objects>'


def _rp_body(objs: str, token: str | None = None, op: str = "RetrievePropertiesEx",
             token_first: bool = True) -> bytes:
    tok = f"<token>{token}</token>" if token else ""
    inner = tok + objs if token_first else objs + tok
    return _soap(f'<{op}Response xmlns="urn:vim25"><returnval>{inner}</returnval></{op}Response>')


def _empty(op: str) -> bytes:
    return _soap(f'<{op}Response xmlns="urn:vim25"></{op}Response>')


_LOGIN_OK = _soap('<LoginResponse xmlns="urn:vim25"><returnval><key>k</key>'
                  '<userName>root</userName></returnval></LoginResponse>')
_VIEW_OK = _soap('<CreateContainerViewResponse xmlns="urn:vim25"><returnval type="ContainerView">'
                 'session[52a1]52b2</returnval></CreateContainerViewResponse>')
_COOKIE = '"5232c0ffee-session"'


class _SoapResp(io.BytesIO):
    def __init__(self, data: bytes, headers: http.client.HTTPMessage) -> None:
        super().__init__(data)
        self.headers = headers

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class _SoapOpener:
    """SOAP 요청을 Body 첫 요소 이름으로 나눠 응답한다. 값이 list면 순서대로 꺼낸다."""

    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.calls: list = []

    def open(self, req, timeout=None):
        body = req.data.decode()
        op = re.search(r"<soapenv:Body><(\w+)", body).group(1)
        self.calls.append({"op": op, "body": body, "cookie": req.get_header("Cookie"),
                           "action": req.get_header("Soapaction"), "url": req.full_url,
                           "timeout": timeout, "method": req.get_method()})
        val = self.routes[op]
        if isinstance(val, list):
            val = val.pop(0)
        if isinstance(val, BaseException):
            raise val
        if isinstance(val, tuple) and val[0] == "fault":
            raise error.HTTPError(req.full_url, 500, "Internal Server Error",
                                  http.client.HTTPMessage(), io.BytesIO(val[1]))
        headers = http.client.HTTPMessage()
        if op == "Login":
            headers["Set-Cookie"] = f"vmware_soap_session={_COOKIE}; Path=/; HttpOnly; Secure;"
        return _SoapResp(val, headers)

    def ops(self) -> list:
        return [c["op"] for c in self.calls]


def _esxi_routes(**over) -> dict:
    routes = {
        "RetrieveServiceContent": _sc_body("HostAgent"),
        "Login": _LOGIN_OK,
        "CreateContainerView": _VIEW_OK,
        "RetrievePropertiesEx": _rp_body(
            _vm_obj("1", name="web", power="poweredOn", cpu="2", mem="4096", ip="192.0.2.11",
                    host="web.example.test", run="guestToolsRunning", ver="guestToolsCurrent")
            + _vm_obj("2", name="=cmd()", power="poweredOn", cpu="4", mem="8192",
                      run="guestToolsNotRunning", ver="guestToolsNotInstalled"),
            token="1"),
        "ContinueRetrievePropertiesEx": _rp_body(
            _vm_obj("3", name="off", power="poweredOff", cpu="1", mem="1024",
                    run="guestToolsNotRunning", ver="guestToolsCurrent"),
            op="ContinueRetrievePropertiesEx"),
        "DestroyView": _empty("DestroyView"),
        "Logout": _empty("Logout"),
    }
    routes.update(over)
    return routes


class _SoapCase(unittest.TestCase):
    ctx = ssl.create_default_context()

    def _patch(self, routes: dict) -> _SoapOpener:
        fake = _SoapOpener(routes)
        p = mock.patch.object(vi.request, "build_opener", return_value=fake)
        p.start()
        self.addCleanup(p.stop)
        return fake


class TestSafeXml(unittest.TestCase):
    def test_rejects_doctype_and_entities(self) -> None:
        bombs = [
            b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x "y">]><a>&x;</a>',
            b'<?xml version="1.0"?><!DOCTYPE a [<!ENTITY x SYSTEM "file:///etc/passwd">]><a>&x;</a>',
            b'<!DOCTYPE a SYSTEM "http://example.com/a.dtd"><a/>',
            b'<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aa"><!ENTITY b "&a;&a;">]><l>&b;</l>',
        ]
        for data in bombs:
            with self.assertRaises(ValueError):
                vi._parse_xml(data)

    def test_rejects_oversized_and_malformed(self) -> None:
        with mock.patch.object(vi, "MAX_SOAP_RESPONSE", 10):
            with self.assertRaises(ValueError):
                vi._parse_xml(b"<a>0123456789</a>")
            with self.assertRaises(ValueError):
                vi._read_capped(io.BytesIO(b"x" * 11))
        for bad in (b"<a>", b"not xml", b"<a></b>"):
            with self.assertRaises(ValueError):
                vi._parse_xml(bad)

    def test_namespaces_resolved(self) -> None:
        root = vi._parse_xml(_sc_body())
        self.assertEqual(root.tag, "{http://schemas.xmlsoap.org/soap/envelope/}Envelope")

    def test_fault_parsed_with_type(self) -> None:
        with self.assertRaises(vi.SoapFault) as cm:
            vi._soap_body(_fault("InvalidLogin", "Cannot complete login due to an incorrect "
                                                 "user name or password."))
        self.assertEqual(cm.exception.fault_type, "InvalidLogin")
        self.assertIn("incorrect user name", cm.exception.message)

    def test_non_envelope_rejected(self) -> None:
        with self.assertRaises(ValueError):
            vi._soap_body(b"<html><body>login</body></html>")


class TestServiceContentAndDetect(_SoapCase):
    def test_service_content_parsed(self) -> None:
        fake = self._patch({"RetrieveServiceContent": _sc_body("HostAgent")})
        sc = vi.retrieve_service_content("esxi.example.test", self.ctx)
        self.assertEqual(sc["apiType"], "HostAgent")
        self.assertEqual(sc["apiVersion"], "7.0.3.0")
        self.assertEqual(sc["sessionManager"], ("SessionManager", "ha-sessionmgr"))
        self.assertEqual(sc["propertyCollector"], ("PropertyCollector", "ha-property-collector"))
        call = fake.calls[0]
        self.assertEqual((call["url"], call["method"], call["timeout"], call["cookie"]),
                         ("https://esxi.example.test/sdk", "POST", vi.DEFAULT_TIMEOUT, None))

    def _resolve(self, routes: dict, api: str = "auto") -> tuple:
        fake = self._patch(routes)
        with mock.patch("sys.stderr", io.StringIO()):
            backend, sc = vi._resolve_backend("h.example.test", self.ctx, api)
        return backend, sc, fake

    def test_auto_hostagent_is_soap(self) -> None:
        self.assertEqual(self._resolve({"RetrieveServiceContent": _sc_body("HostAgent")})[0], "soap")

    def test_auto_virtualcenter_is_rest(self) -> None:
        backend, sc, _ = self._resolve({"RetrieveServiceContent": _sc_body("VirtualCenter")})
        self.assertEqual((backend, sc), ("rest", None))

    def test_auto_falls_back_to_rest_when_sdk_unusable(self) -> None:
        nf = error.HTTPError("https://h/sdk", 404, "nf", http.client.HTTPMessage(), None)
        for val in (nf, b"<html>proxy</html>", b"{}"):
            self.assertEqual(self._resolve({"RetrieveServiceContent": val})[0], "rest")

    def test_auto_does_not_swallow_tls_or_network_errors(self) -> None:
        pin_err = error.URLError(vi.CertPinMismatch("mismatch"))
        with self.assertRaises(error.URLError):
            self._resolve({"RetrieveServiceContent": pin_err})

    def test_rest_override_sends_nothing(self) -> None:
        backend, _, fake = self._resolve({}, api="rest")
        self.assertEqual((backend, fake.calls), ("rest", []))

    def test_soap_override(self) -> None:
        self.assertEqual(self._resolve({"RetrieveServiceContent": _sc_body("VirtualCenter")},
                                       api="soap")[0], "soap")


class TestSoapSession(_SoapCase):
    def _sc(self) -> dict:
        self._patch({"RetrieveServiceContent": _sc_body()})
        return vi.retrieve_service_content("esxi.example.test", self.ctx)

    def test_login_escapes_credentials_and_keeps_cookie(self) -> None:
        sc = self._sc()
        fake = self._patch(_esxi_routes())
        pw = 'p<&>"\'x]]>'
        sess = vi.soap_login("esxi.example.test", "root&<", pw, self.ctx, sc)
        login = fake.calls[0]
        self.assertIn("<userName>root&amp;&lt;</userName>", login["body"])
        self.assertNotIn(pw, login["body"])
        # 서버가 받는 XML을 다시 풀면 원래 값이 나와야 한다.
        root = vi._parse_xml(login["body"].encode())
        self.assertEqual(root.find(".//{urn:vim25}password").text, pw)
        self.assertEqual(login["action"], "urn:vim25/7.0.3.0")
        self.assertIsNone(login["cookie"])
        self.assertEqual(sess.cookie, _COOKIE)
        self.assertNotIn("5232c0ffee", repr(sess))

    def test_login_without_cookie_is_error(self) -> None:
        sc = self._sc()

        class NoCookie(_SoapOpener):
            def open(self, req, timeout=None):
                return _SoapResp(_LOGIN_OK, http.client.HTTPMessage())

        p = mock.patch.object(vi.request, "build_opener", return_value=NoCookie({}))
        p.start()
        self.addCleanup(p.stop)
        with self.assertRaises(ValueError):
            vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)

    def test_invalid_login_fault(self) -> None:
        sc = self._sc()
        self._patch(_esxi_routes(Login=("fault", _fault("InvalidLogin", "Cannot complete login."))))
        with self.assertRaises(vi.SoapFault) as cm:
            vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        self.assertEqual(cm.exception.fault_type, "InvalidLogin")

    def test_http_500_without_fault_keeps_http_error(self) -> None:
        self._patch({"RetrieveServiceContent": ("fault", b"<html>oops</html>")})
        with self.assertRaises(error.HTTPError):
            vi.retrieve_service_content("esxi.example.test", self.ctx)

    def test_collect_pages_maps_and_cleans_up(self) -> None:
        sc = self._sc()
        fake = self._patch(_esxi_routes())
        sess = vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        recs = vi.soap_collect_vms(sess, sc, details=True, tools=True)
        vi.soap_logout(sess, sc)
        self.assertEqual(fake.ops(), ["Login", "CreateContainerView", "RetrievePropertiesEx",
                                      "ContinueRetrievePropertiesEx", "DestroyView", "Logout"])
        # Login 이후 모든 요청에 세션 쿠키, Logout 뒤에는 메모리에서도 지운다.
        self.assertTrue(all(c["cookie"] == f"vmware_soap_session={_COOKIE}"
                            for c in fake.calls[1:]))
        self.assertIsNone(sess.cookie)
        body = {c["op"]: c["body"] for c in fake.calls}
        self.assertIn("<token>1</token>", body["ContinueRetrievePropertiesEx"])
        self.assertIn('<_this type="ContainerView">session[52a1]52b2</_this>', body["DestroyView"])
        self.assertIn('<container type="Folder">ha-folder-root</container>',
                      body["CreateContainerView"])
        self.assertIn("<pathSet>guest.toolsVersionStatus2</pathSet>", body["RetrievePropertiesEx"])
        self.assertEqual(list(recs[0].keys()), [
            "vm_id", "name", "power_state", "cpu", "memory_mib", "ip_address", "guest_hostname",
            "health", "tools_run_state", "tools_version_status", "tools_health"])
        self.assertEqual(recs[0], {
            "vm_id": "1", "name": "web", "power_state": "POWERED_ON", "cpu": 2,
            "memory_mib": 4096, "ip_address": "192.0.2.11", "guest_hostname": "web.example.test",
            "health": "running", "tools_run_state": "RUNNING", "tools_version_status": "CURRENT",
            "tools_health": "OK"})
        self.assertEqual([(r["vm_id"], r["health"], r["tools_health"]) for r in recs],
                         [("1", "running", "OK"), ("2", "running", "TOOLS_NOT_INSTALLED"),
                          ("3", "stopped", "N/A")])
        self.assertEqual(recs[2]["tools_run_state"], "")   # 꺼진 VM은 tools 칸을 비운다(REST와 같다)

    def test_property_filter_exact_sequence(self) -> None:
        # WSDL 순서: PropertyFilterSpec(propSet, objectSet), PropertySpec(type, all, pathSet),
        # ObjectSpec(obj, skip, selectSet), TraversalSpec(name, type, path, skip)
        paths = "".join(f"<pathSet>{p}</pathSet>" for p in (
            "name", "runtime.powerState", "config.hardware.numCPU", "config.hardware.memoryMB",
            "guest.ipAddress", "guest.hostName", "guest.toolsRunningStatus",
            "guest.toolsVersionStatus2"))
        self.assertEqual(
            vi._vm_property_filter(("ContainerView", "session[1]2")),
            "<specSet><propSet><type>VirtualMachine</type><all>false</all>" + paths + "</propSet>"
            '<objectSet><obj type="ContainerView">session[1]2</obj><skip>true</skip>'
            '<selectSet xsi:type="TraversalSpec"><name>traverseView</name><type>ContainerView</type>'
            "<path>view</path><skip>false</skip></selectSet></objectSet></specSet>")

    def test_token_after_objects_also_parsed(self) -> None:
        root = vi._soap_body(_rp_body(_vm_obj("7", name="a"), token="t9", token_first=False))
        found, token = vi._parse_retrieve_result(root.find("{urn:vim25}returnval"))
        self.assertEqual((found, token), ([("7", {"name": "a"})], "t9"))

    def test_wrong_response_name_is_not_empty_result(self) -> None:
        sc = self._sc()
        self._patch(_esxi_routes(ContinueRetrievePropertiesEx=_empty("DestroyView")))
        sess = vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        with self.assertRaises(ValueError):
            vi.soap_collect_vms(sess, sc, False)

    def test_cr_and_invalid_chars_in_credentials(self) -> None:
        sc = self._sc()
        fake = self._patch(_esxi_routes())
        vi.soap_login("esxi.example.test", "u", "a\rb\nc", self.ctx, sc)
        root = vi._parse_xml(fake.calls[0]["body"].encode())
        self.assertEqual(root.find(".//{urn:vim25}password").text, "a\rb\nc")
        with self.assertRaises(ValueError) as cm:
            vi.soap_login("esxi.example.test", "u", "bad\x01pw", self.ctx, sc)
        self.assertNotIn("bad", str(cm.exception))
        self.assertEqual(len(fake.calls), 1)   # 보낼 수 없는 값이면 요청 자체를 하지 않는다

    def test_timeout_reading_fault_body_is_not_http_error(self) -> None:
        class SlowBody(io.BytesIO):
            def read(self, *a):
                raise TimeoutError("read timed out")

        err = error.HTTPError("https://h/sdk", 500, "x", http.client.HTTPMessage(), SlowBody())
        self._patch({"RetrieveServiceContent": err})
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(TimeoutError):
            vi._resolve_backend("h.example.test", self.ctx, "auto")

    def test_flags_only_choose_columns(self) -> None:
        sc = self._sc()
        fake = self._patch(_esxi_routes())
        sess = vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        recs = vi.soap_collect_vms(sess, sc, details=False, tools=False)
        self.assertEqual(fake.ops().count("RetrievePropertiesEx"), 1)
        self.assertEqual({(r["ip_address"], r["guest_hostname"], r["tools_health"]) for r in recs},
                         {("", "", "")})

    def test_empty_result_and_destroy_on_failure(self) -> None:
        sc = self._sc()
        fake = self._patch(_esxi_routes(RetrievePropertiesEx=_empty("RetrievePropertiesEx")))
        sess = vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        self.assertEqual(vi.soap_collect_vms(sess, sc, False), [])
        fake = self._patch(_esxi_routes(
            RetrievePropertiesEx=("fault", _fault("NotAuthenticated",
                                                  "The session is not authenticated."))))
        with self.assertRaises(vi.SoapFault):
            vi.soap_collect_vms(sess, sc, False)
        self.assertEqual(fake.ops()[-1], "DestroyView")

    def test_tools_version_mapping_all_documented_values(self) -> None:
        expected = {
            "guestToolsCurrent": "OK", "guestToolsUnmanaged": "OK", "guestToolsSupportedNew": "OK",
            "guestToolsNeedUpgrade": "TOOLS_OUTDATED", "guestToolsSupportedOld": "TOOLS_OUTDATED",
            "guestToolsNotInstalled": "TOOLS_NOT_INSTALLED",
            "guestToolsTooOld": "TOOLS_UNSUPPORTED", "guestToolsTooNew": "TOOLS_UNSUPPORTED",
            "guestToolsBlacklisted": "TOOLS_UNSUPPORTED", "guestToolsSomethingNew": "UNKNOWN",
        }
        for ver, verdict in expected.items():
            mapped = vi._TOOLS_VERSION_MAP.get(ver, ver)
            self.assertEqual(vi.assess_tools("POWERED_ON", "RUNNING", mapped), verdict, ver)
        for run, verdict in (("guestToolsRunning", "OK"), ("guestToolsExecutingScripts", "OK"),
                             ("guestToolsNotRunning", "TOOLS_NOT_RUNNING"), ("", "UNKNOWN"),
                             ("guestToolsOther", "UNKNOWN")):
            mapped = vi._TOOLS_RUN_MAP.get(run, run)
            self.assertEqual(vi.assess_tools("POWERED_ON", mapped, "CURRENT"), verdict, run)
        self.assertEqual({vi._POWER_MAP[k] for k in ("poweredOn", "poweredOff", "suspended")},
                         {"POWERED_ON", "POWERED_OFF", "SUSPENDED"})

    def test_paging_stops_at_cap(self) -> None:
        sc = self._sc()
        loop = _rp_body(_vm_obj("9", name="x", power="poweredOff"), token="again",
                        op="ContinueRetrievePropertiesEx")

        class Loop(_SoapOpener):
            def open(self, req, timeout=None):
                if b"ContinueRetrievePropertiesEx" in req.data:
                    return _SoapResp(loop, http.client.HTTPMessage())
                return super().open(req, timeout)

        p = mock.patch.object(vi.request, "build_opener", return_value=Loop(_esxi_routes()))
        p.start()
        self.addCleanup(p.stop)
        sess = vi.soap_login("esxi.example.test", "u", "p", self.ctx, sc)
        with mock.patch.object(vi, "_SOAP_MAX_PAGES", 3), self.assertRaises(ValueError):
            vi.soap_collect_vms(sess, sc, False)


class TestMainEsxi(_SoapCase):
    def _main(self, routes: dict, argv: list, cfg=None) -> tuple:
        fake = self._patch(routes)
        cfg = cfg or vi.Config("esxi.example.test", "root", "S3cr3t!pw", False, None)
        out, err = io.StringIO(), io.StringIO()
        code = None
        with mock.patch.object(vi, "load_config", return_value=cfg), \
             mock.patch("sys.argv", ["vcenter_inventory.py", *argv]), \
             mock.patch("sys.stderr", err), mock.patch("sys.stdout", out):
            try:
                vi.main()
            except SystemExit as e:
                code = e.code
        return fake, out.getvalue(), err.getvalue(), code

    def test_esxi_end_to_end_csv(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.csv")
            fake, out, err, code = self._main(_esxi_routes(), ["--tools", "--details", "--csv", path])
            with open(path, encoding="utf-8-sig", newline="") as f:
                rows = list(csv.reader(f))
        self.assertIsNone(code)
        self.assertEqual(fake.ops()[0], "RetrieveServiceContent")
        self.assertEqual(fake.ops()[-1], "Logout")
        self.assertIn("HostAgent", err)
        self.assertIn("Tools  |  N/A=1  OK=1  TOOLS_NOT_INSTALLED=1", out)
        self.assertEqual(rows[2][rows[0].index("name")], "'=cmd()")
        for text in (out, err):
            self.assertNotIn("S3cr3t!pw", text)
            self.assertNotIn("5232c0ffee", text)

    def test_json_file_has_targets_summary_and_vms(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out.json")
            _, out, err, code = self._main(_esxi_routes(), ["--tools", "--json", path])
            with open(path, encoding="utf-8") as f:
                raw = f.read()
        self.assertIsNone(code)
        self.assertIn("총 3대", out)          # 파일로 낼 때는 표도 그대로 나온다
        doc = json.loads(raw)
        self.assertEqual(doc["schema_version"], 1)
        self.assertEqual(doc["targets"], [{"env": ".env", "host": "esxi.example.test", "ok": True,
                                           "vms": 3, "error": None}])
        self.assertEqual(doc["summary"]["total"], 3)
        self.assertEqual(doc["summary"]["tools_health"],
                         {"N/A": 1, "OK": 1, "TOOLS_NOT_INSTALLED": 1})
        self.assertEqual(sorted(v["vm_id"] for v in doc["vms"]), ["1", "2", "3"])
        # JSON은 수식 이스케이프를 하지 않는다(스프레드시트 형식이 아니다).
        self.assertIn("=cmd()", [v["name"] for v in doc["vms"]])
        self.assertNotIn("S3cr3t!pw", raw + out + err)
        self.assertNotIn("5232c0ffee", raw)

    def test_json_stdout_replaces_table_and_is_ascii(self) -> None:
        routes = _esxi_routes(RetrievePropertiesEx=_rp_body(
            _vm_obj("1", name="\uac00\x9b2J", power="poweredOn", cpu="1", mem="1")))
        _, out, err, code = self._main(routes, ["--json", "-"])
        self.assertIsNone(code)
        self.assertNotIn("총 ", out)
        self.assertTrue(out.isascii())
        self.assertNotIn("\x9b", out)    # C1 CSI. XML 1.0이 실어 나를 수 있는 제어문자
        self.assertEqual(json.loads(out)["vms"][0]["name"], "\uac00\x9b2J")

    def test_diff_against_previous_csv_then_overwrite(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "last.csv")
            _, _, _, code = self._main(_esxi_routes(), ["--tools", "--csv", path])
            self.assertIsNone(code)
            # 2번 VM이 사라지고, 3번이 켜지고, 4번이 새로 생겼다. =cmd() 이름은 그대로다.
            routes = _esxi_routes(
                RetrievePropertiesEx=_rp_body(
                    _vm_obj("1", name="web", power="poweredOn", cpu="2", mem="4096",
                            run="guestToolsRunning", ver="guestToolsCurrent")
                    + _vm_obj("3", name="off", power="poweredOn", cpu="1", mem="1024",
                              run="guestToolsRunning", ver="guestToolsCurrent")
                    + _vm_obj("4", name="new", power="poweredOff", cpu="1", mem="512")))
            jpath = os.path.join(d, "out.json")
            _, out, _, code = self._main(
                routes, ["--tools", "--diff", path, "--csv", path, "--json", jpath])
            with open(path, encoding="utf-8-sig", newline="") as f:
                ids = [r["vm_id"] for r in csv.DictReader(f)]
            with open(jpath, encoding="utf-8") as f:
                doc = json.load(f)
        self.assertIsNone(code)
        self.assertIn("추가 1대  삭제 1대  변경 1대(3항목)", out)
        self.assertIn("+ [esxi.example.test] 4  new", out)
        self.assertIn("- [esxi.example.test] 2  '=cmd()", out)
        self.assertIn("~ [esxi.example.test] 3  off  power_state: POWERED_OFF -> POWERED_ON", out)
        self.assertIn("tools_health: N/A -> OK", out)
        self.assertNotIn("  1  web", out)                # 바뀌지 않은 VM은 나오지 않는다
        self.assertEqual(sorted(ids), ["1", "3", "4"])   # 비교 뒤에 새 결과로 덮어썼다
        self.assertEqual([e["vm_id"] for e in doc["diff"]["added"]], ["4"])
        self.assertFalse(doc["diff"]["removed_skipped"])

    def test_csv_and_json_same_path_is_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "out")
            fake, _, err, code = self._main(_esxi_routes(), ["--csv", path, "--json", path])
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])

    def test_json_over_diff_baseline_is_usage_error(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "last.csv")
            fake, _, _, code = self._main(_esxi_routes(), ["--diff", path, "--json", path])
        self.assertEqual(code, 2)
        self.assertEqual(fake.calls, [])

    @unittest.skipUnless(hasattr(os, "symlink") and os.name == "posix", "POSIX 심볼릭 링크")
    def test_same_path_through_symlinked_dir(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            real = os.path.join(d, "data")
            os.mkdir(real)
            os.symlink(real, os.path.join(d, "alias"))
            self.assertTrue(vi._same_path(os.path.join(real, "out"), os.path.join(d, "alias", "out")))

    def test_diff_missing_file_is_first_run(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "none.csv")
            _, out, err, code = self._main(_esxi_routes(), ["--diff", path])
        self.assertIsNone(code)
        self.assertIn("비교를 건너뜁니다", err)
        self.assertNotIn("지난 CSV 대비", out)

    def test_diff_bad_file_stops_before_connecting(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "bad.csv")
            with open(path, "w", encoding="utf-8") as f:
                f.write("a,b\n1,2\n")
            fake, _, _, code = self._main(_esxi_routes(), ["--diff", path])
        self.assertIn("vm_id", str(code))
        self.assertEqual(fake.calls, [])

    def test_fail_on_issues_exit_code(self) -> None:
        # 기본 경로에는 TOOLS_NOT_INSTALLED VM이 하나 있다.
        _, out, err, code = self._main(_esxi_routes(), ["--tools", "--fail-on-issues"])
        self.assertEqual(code, 3)   # 모니터링이 기대는 값. 상수가 바뀌면 깨져야 한다
        self.assertIn("문제 VM 1대", err)
        self.assertIn("총 3대", out)                       # 표는 먼저 다 나온다
        _, _, _, code = self._main(_esxi_routes(), ["--tools"])
        self.assertIsNone(code)                            # 옵션이 없으면 0

    def test_fail_on_issues_healthy_is_zero(self) -> None:
        routes = _esxi_routes(RetrievePropertiesEx=_rp_body(
            _vm_obj("1", name="web", power="poweredOn", cpu="2", mem="4096",
                    run="guestToolsRunning", ver="guestToolsCurrent")
            + _vm_obj("2", name="off", power="poweredOff", cpu="1", mem="1")))
        _, _, _, code = self._main(routes, ["--tools", "--fail-on-issues", "--json", "-"])
        self.assertIsNone(code)

    def test_fail_on_issues_without_tools_warns(self) -> None:
        _, _, err, code = self._main(_esxi_routes(), ["--fail-on-issues"])
        self.assertIsNone(code)
        self.assertIn("--tools 없이", err)

    def test_json_counts_issues(self) -> None:
        _, out, _, _ = self._main(_esxi_routes(), ["--tools", "--json", "-"])
        self.assertEqual(json.loads(out)["summary"]["issues"], 1)

    def test_invalid_login_message_and_no_logout(self) -> None:
        routes = _esxi_routes(Login=("fault", _fault("InvalidLogin", "Cannot complete login.")))
        fake, out, err, code = self._main(routes, [])
        self.assertIn("인증 실패", str(code))
        self.assertNotIn("S3cr3t!pw", str(code) + out + err)
        self.assertNotIn("Logout", fake.ops())

    def test_logout_after_collect_failure(self) -> None:
        routes = _esxi_routes(RetrievePropertiesEx=("fault", _fault("NotAuthenticated", "x")))
        fake, _, _, code = self._main(routes, [])
        self.assertIn("NotAuthenticated", str(code))
        self.assertEqual(fake.ops()[-2:], ["DestroyView", "Logout"])

    def test_config_repr_hides_password(self) -> None:
        text = repr(vi.Config("h.example.test", "u", "S3cr3t!pw", False, None))
        self.assertNotIn("S3cr3t!pw", text)
        self.assertIn("password='***'", text)

    def test_server_fault_text_control_chars_removed(self) -> None:
        routes = _esxi_routes(RetrievePropertiesEx=("fault", _fault("SystemError", "a\x1b[2Jb")))
        _, _, _, code = self._main(routes, [])
        self.assertNotIn("\x1b", str(code))

    def test_bad_ca_file_fails_only_that_target(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            ca = os.path.join(d, "bad.pem")
            with open(ca, "w", encoding="ascii") as f:
                f.write("not a certificate")
            cfg = vi.Config("vc.example.test", "u", "p", False, ca)
            _, _, _, code = self._main({}, [], cfg=cfg)
        self.assertIn("통신 오류", str(code))

    def test_plain_five_tuple_config_still_accepted(self) -> None:
        cfg = vi.Config(*("h.example.test", "u", "p", False, None))
        self.assertEqual((cfg.api, cfg.cert_sha256), ("auto", None))


_PIN_A = "ab" * 32


class TestPinConfig(unittest.TestCase):
    def _load(self, env: dict) -> tuple:
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(vi, "load_env"):
            return vi.load_config()

    def test_pin_normalized(self) -> None:
        colon = ":".join(["AB"] * 32)
        self.assertEqual(self._load(_env(VCENTER_CERT_SHA256=colon)).cert_sha256, _PIN_A)
        self.assertIsNone(self._load(_env()).cert_sha256)

    def test_bad_pin_and_api_rejected(self) -> None:
        for kw in ({"VCENTER_CERT_SHA256": "abcd"}, {"VCENTER_CERT_SHA256": "zz" * 32},
                   {"VCENTER_API": "graphql"}):
            with self.assertRaises(SystemExit):
                self._load(_env(**kw))

    def test_pin_skips_missing_ca_file_check(self) -> None:
        cfg = self._load(_env(VCENTER_CA_FILE="definitely_missing_ca.pem", VCENTER_CERT_SHA256=_PIN_A))
        self.assertEqual(cfg.cert_sha256, _PIN_A)

    def test_api_values(self) -> None:
        self.assertEqual(self._load(_env()).api, "auto")
        self.assertEqual(self._load(_env(VCENTER_API="SOAP")).api, "soap")

    def test_pinned_context_replaces_chain_and_hostname_checks(self) -> None:
        ctx = vi._ssl_context(True, None, _PIN_A)
        self.assertIsInstance(ctx, vi._PinnedContext)
        self.assertFalse(ctx.check_hostname)
        self.assertEqual(ctx.pin_sha256, _PIN_A)


class _FakeSSLSock:
    def __init__(self, der: bytes | None) -> None:
        self.der = der
        self.closed = False
        self.sent = b""

    def getpeercert(self, binary_form=False):
        return self.der

    def sendall(self, data):
        self.sent += data

    def close(self):
        self.closed = True


class TestPinFakeSocket(unittest.TestCase):
    der = b"fake-der-certificate"

    def _wrap(self, pin: str, der: bytes | None) -> tuple:
        fake = _FakeSSLSock(der)
        ctx = vi._PinnedContext.create(pin)
        with mock.patch.object(ssl.SSLContext, "wrap_socket", return_value=fake):
            try:
                return ctx.wrap_socket(object(), server_hostname="h"), fake, None
            except vi.CertPinMismatch as e:
                return None, fake, e

    def test_match_returns_socket(self) -> None:
        pin = hashlib.sha256(self.der).hexdigest().upper()
        got, fake, err = self._wrap(pin, self.der)
        self.assertIs(got, fake)
        self.assertIsNone(err)
        self.assertFalse(fake.closed)

    def test_mismatch_closes_and_shows_observed(self) -> None:
        got, fake, err = self._wrap(_PIN_A, self.der)
        self.assertIsNone(got)
        self.assertTrue(fake.closed)
        self.assertEqual(fake.sent, b"")
        observed = vi.format_fingerprint(hashlib.sha256(self.der).hexdigest())
        self.assertIn(observed, str(err))

    def test_missing_cert_fails_closed(self) -> None:
        self.assertIsNotNone(self._wrap(_PIN_A, None)[2])


def _make_cert(d: str) -> tuple:
    cert, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                    "-out", cert, "-days", "2", "-subj", "/CN=vmpulse-test/DC=example",
                    "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True, timeout=60)
    with open(cert, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    return cert, key, hashlib.sha256(der).hexdigest()


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI 필요(테스트 인증서 생성)")
class TestPinLiveTls(unittest.TestCase):
    """로컬 TLS 서버로 실제 핸드셰이크. 지문이 다르면 서버가 요청을 하나도 받지 않아야 한다."""

    @classmethod
    def setUpClass(cls) -> None:
        import http.server
        import threading

        cls.tmp = tempfile.TemporaryDirectory()
        cert, key, cls.fp = _make_cert(cls.tmp.name)
        cls.seen = []
        cls.raw = []
        seen, raw = cls.seen, cls.raw

        class H(http.server.BaseHTTPRequestHandler):
            def handle(self) -> None:
                # 요청 줄 파싱 전에 소켓에 들어온 바이트(일부라도)를 남긴다.
                try:
                    raw.append(self.rfile.peek(1)[:16])
                except OSError:
                    raw.append(b"")
                super().handle()

            def do_GET(self) -> None:
                seen.append(self.path)
                body = b'"ok"'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a) -> None:
                pass

        class S(http.server.HTTPServer):
            def handle_error(self, *a) -> None:
                pass

        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(cert, key)
        cls.srv = S(("127.0.0.1", 0), H)
        cls.srv.socket = sctx.wrap_socket(cls.srv.socket, server_side=True)
        cls.host = f"127.0.0.1:{cls.srv.server_port}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.tmp.cleanup()

    def setUp(self) -> None:
        del self.seen[:]
        del self.raw[:]

    def _get(self, pin: str) -> Any:
        req = request.Request(f"https://{self.host}/api/x", headers={"vmware-api-session-id": "tok"})
        return vi._open(req, vi._ssl_context(False, None, pin), timeout=5)

    def test_default_context_rejects_self_signed(self) -> None:
        req = request.Request(f"https://{self.host}/api/x")
        with self.assertRaises(error.URLError) as cm:
            vi._open(req, vi._ssl_context(False), timeout=5)
        self.assertIsInstance(cm.exception.reason, ssl.SSLCertVerificationError)

    def test_pin_match_allows_request(self) -> None:
        self.assertEqual(self._get(vi.format_fingerprint(self.fp)), "ok")
        self.assertEqual(self.seen, ["/api/x"])

    def test_pin_mismatch_sends_no_request(self) -> None:
        with self.assertRaises(error.URLError) as cm:
            self._get(_PIN_A)
        self.assertIsInstance(cm.exception.reason, vi.CertPinMismatch)
        self.assertIn(vi.format_fingerprint(self.fp), str(cm.exception.reason))
        # 서버는 연결을 순서대로 처리하므로 다음 요청이 끝나면 앞 연결의 기록도 끝나 있다.
        self.assertEqual(self._get(self.fp), "ok")
        # 지문이 틀린 연결은 핸들러까지 오지 않거나(서버 accept 단계에서 끝남) 빈 바이트만 남긴다.
        self.assertEqual([r for r in self.raw if r], [self.raw[-1]])
        self.assertTrue(self.raw[-1].startswith(b"GET /api/x"))
        self.assertEqual(self.seen, ["/api/x"])

    def test_show_cert_output(self) -> None:
        text = vi.show_cert(self.host, self.fp)
        self.assertIn("CN=vmpulse-test", text)
        self.assertIn("IP Address:127.0.0.1", text)
        self.assertIn(f"SHA-256     {vi.format_fingerprint(self.fp)}", text)
        self.assertIn("pin         일치", text)
        self.assertIn(f"VCENTER_CERT_SHA256={vi.format_fingerprint(self.fp)}", text)
        self.assertEqual(self.seen, [])   # HTTP 요청은 보내지 않는다

    def test_collect_one_pin_mismatch_exits_with_observed(self) -> None:
        args = argparse.Namespace(details=False, tools=False)
        with mock.patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit) as cm:
            vi._collect_one(self.host, "u", "p", False, None, args, api="auto", pin=_PIN_A)
        self.assertIn(vi.format_fingerprint(self.fp), str(cm.exception.code))
        self.assertEqual(self.seen, [])


class TestShowCertCli(unittest.TestCase):
    def _run(self, argv: list, env_text: str | None = None) -> tuple:
        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            argv = list(argv)
            if env_text is not None:
                path = os.path.join(d, "esxi.env")
                with open(path, "w", encoding="utf-8") as f:
                    f.write(env_text)
                argv += ["--env", path, "--env", path]   # 여러 대 모드(file_only)
            with mock.patch.object(vi, "show_cert", return_value="CERT") as sc, \
                 mock.patch.object(vi, "load_config") as lc, \
                 mock.patch("sys.argv", ["vcenter_inventory.py", *argv]), \
                 mock.patch("sys.stdout", out):
                vi.main()
        lc.assert_not_called()   # 계정, 비밀번호를 읽지 않는다
        return sc, out.getvalue()

    def test_explicit_host(self) -> None:
        sc, out = self._run(["--show-cert", "192.0.2.10"])
        sc.assert_called_once_with("192.0.2.10", None)
        self.assertEqual(out.strip(), "CERT")

    def test_host_from_env_without_credentials(self) -> None:
        pin = ":".join(["AB"] * 32)
        sc, _ = self._run(["--show-cert"], f"VCENTER_HOST=192.0.2.20\nVCENTER_CERT_SHA256={pin}\n")
        self.assertEqual(sc.call_args_list, [mock.call("192.0.2.20", _PIN_A)] * 2)

    def test_bad_host_rejected(self) -> None:
        with mock.patch("sys.argv", ["vcenter_inventory.py", "--show-cert", "https://x/"]), \
             self.assertRaises(SystemExit):
            vi.main()

    def test_format_without_decoder(self) -> None:
        with mock.patch.object(vi, "fetch_peer_cert", return_value=b"der"), \
             mock.patch.object(vi, "describe_cert", return_value={}):
            text = vi.show_cert("192.0.2.10")
        self.assertIn(vi.format_fingerprint(hashlib.sha256(b"der").hexdigest()), text)


class TestMultiEnv(unittest.TestCase):
    def test_each_file_keeps_its_own_api_and_pin(self) -> None:
        calls = []

        def fake_collect(host, user, password, insecure, cafile, args, api="auto", pin=None):
            calls.append((host, user, api, pin))
            if host == "bad.example.test":
                sys.exit("접속 실패")
            return [{"vm_id": "1", "name": f"vm-{host}", "power_state": "POWERED_ON",
                     "health": "running", "ip_address": "", "tools_health": ""}]

        files = {
            "esxi.env": "VCENTER_HOST=192.0.2.30\nVCENTER_USER=root\nVCENTER_PASSWORD=a\n"
                        f"VCENTER_API=soap\nVCENTER_CERT_SHA256={_PIN_A}\n",
            "vc.env": "VCENTER_HOST=vc.example.test\nVCENTER_USER=ro\nVCENTER_PASSWORD=b\n",
            "bad.env": "VCENTER_HOST=bad.example.test\nVCENTER_USER=x\nVCENTER_PASSWORD=c\n",
        }
        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            argv = []
            for name, text in files.items():
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
                argv += ["--env", os.path.join(d, name)]
            # 셸 환경변수는 여러 대 모드에서 섞이지 않아야 한다.
            with mock.patch.dict(os.environ, {"VCENTER_API": "rest"}, clear=False), \
                 mock.patch.object(vi, "_collect_one", side_effect=fake_collect), \
                 mock.patch("sys.argv", ["vcenter_inventory.py", *argv]), \
                 mock.patch("sys.stdout", out), mock.patch("sys.stderr", err), \
                 self.assertRaises(SystemExit) as cm:
                vi.main()
        self.assertEqual(calls, [("192.0.2.30", "root", "soap", _PIN_A),
                                 ("vc.example.test", "ro", "auto", None),
                                 ("bad.example.test", "x", "auto", None)])
        self.assertIn("3대 중 1대 실패", str(cm.exception.code))
        self.assertIn("vCenter  |  192.0.2.30=1  vc.example.test=1", out.getvalue())

    def test_json_reports_failed_target(self) -> None:
        def fake_collect(host, *a, **kw):
            if host == "bad.example.test":
                sys.exit("접속 실패: timed out")
            return [{"vm_id": "vm-1", "name": "a", "power_state": "POWERED_ON", "health": "running"}]

        out = io.StringIO()
        with tempfile.TemporaryDirectory() as d:
            argv = []
            for name, host in (("ok.env", "vc.example.test"), ("bad.env", "bad.example.test")):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(f"VCENTER_HOST={host}\nVCENTER_USER=u\nVCENTER_PASSWORD=Pw-{name}\n")
                argv += ["--env", os.path.join(d, name)]
            argv += ["--env", os.path.join(d, "missing.env")]
            with mock.patch.object(vi, "_collect_one", side_effect=fake_collect), \
                 mock.patch("sys.argv", ["vcenter_inventory.py", *argv, "--json", "-"]), \
                 mock.patch("sys.stdout", out), mock.patch("sys.stderr", io.StringIO()), \
                 self.assertRaises(SystemExit) as cm:
                vi.main()
        self.assertIn("3대 중 2대 실패", str(cm.exception.code))
        doc = json.loads(out.getvalue())
        self.assertEqual([(t["host"], t["ok"], t["vms"]) for t in doc["targets"]],
                         [("vc.example.test", True, 1), ("bad.example.test", False, 0),
                          (None, False, 0)])
        self.assertIn("timed out", doc["targets"][1]["error"])
        self.assertEqual(doc["vms"][0]["vcenter"], "vc.example.test")
        self.assertNotIn("Pw-", out.getvalue())


if __name__ == "__main__":
    unittest.main()
