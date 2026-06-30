"""vcenter_inventory의 순수 함수 단위 테스트 (의존성 0, 네트워크 불필요).

assess_health / summarize 등 vCenter 접속 없이 검증 가능한 함수만 다룬다.

    python -m unittest test_inventory -v
"""
import os
import tempfile
import unittest

from vcenter_inventory import assess_health, summarize, write_csv, load_env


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


if __name__ == "__main__":
    unittest.main()
