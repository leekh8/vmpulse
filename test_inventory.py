"""vcenter_inventory의 순수 함수 단위 테스트 (의존성 0, 네트워크 불필요).

assess_health / summarize 등 vCenter 접속 없이 검증 가능한 함수만 다룬다.

    python -m unittest test_inventory -v
"""
import unittest

from vcenter_inventory import assess_health, summarize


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


if __name__ == "__main__":
    unittest.main()
