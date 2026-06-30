"""vCenter VM 인벤토리 수집 (읽기 전용, 외부 의존성 0).

vSphere(vCenter) REST API를 Python 표준 라이브러리(urllib)만으로 호출한다.
pip install이 필요 없다 — pyvmomi 같은 SDK를 쓰지 않으므로 어떤 패키지도
설치하지 않는다. 이 단계에서는 외부 저장소(구글 시트 등)에 아무것도 쓰지 않는다.

접속 정보는 .env에서 로드한다(.env.example 참고). 코드에는 어떤 환경
특정 값도 하드코딩하지 않는다.

vSphere 7.0 U2+ 의 /api 경로를 사용한다. 더 구버전이면 /rest/com/vmware/...
경로를 써야 한다(README 참고).

사용:
    python vcenter_inventory.py                  # VM 목록 + 전원 상태
    python vcenter_inventory.py --details        # 게스트 IP/호스트명까지 (Tools 필요, 느림)
    python vcenter_inventory.py --csv out.csv
"""
from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import ssl
import sys
from typing import Any
from urllib import request, error


def load_env(path: str = ".env") -> None:
    """.env를 표준 라이브러리만으로 파싱해 환경변수로 주입한다(python-dotenv 불필요)."""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            os.environ.setdefault(key.strip(), value.strip())


def _ssl_context(insecure: bool) -> ssl.SSLContext | None:
    """insecure=True면 인증서 검증을 끈 SSL 컨텍스트를, 아니면 None(기본 검증)을 반환한다."""
    return ssl._create_unverified_context() if insecure else None


def login(host: str, user: str, password: str, insecure: bool) -> str:
    """세션을 생성하고 API 세션 토큰을 반환한다.

    Args:
        host: vCenter 호스트(FQDN/IP).
        user: 로그인 계정 (예: administrator@vsphere.local).
        password: 계정 비밀번호.
        insecure: True면 TLS 인증서 검증을 생략한다.

    Returns:
        이후 요청의 ``vmware-api-session-id`` 헤더에 쓸 세션 토큰 문자열.

    Raises:
        urllib.error.HTTPError: 인증 실패(401) 등 HTTP 오류.
        urllib.error.URLError: 접속/네트워크/인증서 오류.
    """
    url = f"https://{host}/api/session"
    cred = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = request.Request(url, method="POST", headers={"Authorization": f"Basic {cred}"})
    with request.urlopen(req, context=_ssl_context(insecure)) as resp:
        return json.loads(resp.read().decode())


def api_get(host: str, path: str, token: str, insecure: bool) -> Any:
    """세션 토큰으로 GET 요청을 보내고 JSON을 반환한다."""
    req = request.Request(f"https://{host}{path}",
                          headers={"vmware-api-session-id": token})
    with request.urlopen(req, context=_ssl_context(insecure)) as resp:
        return json.loads(resp.read().decode())


def assess_health(power_state: str) -> str:
    """전원 상태로 1차 헬스를 판정한다.

    REST 목록 API는 전원 상태까지만 준다. VMware Tools heartbeat 기반의
    정밀 헬스는 이후 단계에서 게스트 API로 보강한다.

    Args:
        power_state: vCenter 전원 상태(POWERED_ON / POWERED_OFF / SUSPENDED 등).

    Returns:
        ``running`` / ``stopped`` / ``suspended`` 중 하나, 매핑 불가 시 ``unknown``.
    """
    return {
        "POWERED_ON": "running",
        "POWERED_OFF": "stopped",
        "SUSPENDED": "suspended",
    }.get(power_state, "unknown")


def collect_vms(host: str, token: str, insecure: bool, details: bool) -> list[dict]:
    """전체 VM을 조회해 레코드 목록으로 반환한다.

    Args:
        host: vCenter 호스트(FQDN/IP).
        token: ``login``으로 받은 세션 토큰.
        insecure: True면 TLS 인증서 검증을 생략한다.
        details: True면 VM별 게스트 IP/호스트명까지 추가 조회한다(느림, Tools 필요).

    Returns:
        VM별 dict 레코드 리스트(vm_id/name/power_state/cpu/memory_mib/
        ip_address/guest_hostname/health 키).

    Raises:
        urllib.error.HTTPError: 목록 조회 HTTP 오류.
        urllib.error.URLError: 접속/네트워크 오류.
    """
    vms = api_get(host, "/api/vcenter/vm", token, insecure)
    records = []
    for vm in vms:
        rec = {
            "vm_id": vm.get("vm", ""),          # moref (vm-NNNN) — 1차 매칭 키
            "name": vm.get("name", ""),
            "power_state": vm.get("power_state", ""),
            "cpu": vm.get("cpu_count", ""),
            "memory_mib": vm.get("memory_size_MiB", ""),
            "ip_address": "",
            "guest_hostname": "",
            "health": assess_health(vm.get("power_state", "")),
        }
        if details:
            rec["ip_address"], rec["guest_hostname"] = _guest_identity(
                host, vm.get("vm", ""), token, insecure
            )
        records.append(rec)
    return records


def _guest_identity(host: str, vm_id: str, token: str, insecure: bool) -> tuple[str, str]:
    """게스트 IP/호스트명을 조회한다 (VMware Tools 필요 — 없으면 빈값)."""
    try:
        data = api_get(host, f"/api/vcenter/vm/{vm_id}/guest/identity", token, insecure)
        return data.get("ip_address", "") or "", data.get("host_name", "") or ""
    except (error.HTTPError, error.URLError):
        return "", ""   # Tools 미설치/미실행, 일시 네트워크 오류 등 — 해당 VM만 건너뜀


def summarize(records: list[dict]) -> str:
    """상태별 개수 요약 문자열 (예: running=12  stopped=3)."""
    counts: dict[str, int] = {}
    for r in records:
        counts[r["health"]] = counts.get(r["health"], 0) + 1
    return "  ".join(f"{k}={v}" for k, v in sorted(counts.items()))


def print_table(records: list[dict]) -> None:
    """수집 결과를 콘솔에 정렬된 표로 출력한다."""
    cols = [("name", 28), ("power_state", 12), ("health", 9),
            ("ip_address", 16), ("vm_id", 12)]
    header = "  ".join(f"{t:<{w}}" for t, w in cols)
    print(header)
    print("-" * len(header))
    for r in sorted(records, key=lambda x: (x["health"], x["name"])):
        print("  ".join(f"{str(r[c])[:w]:<{w}}" for c, w in cols))
    print(f"\n총 {len(records)}대  |  " + summarize(records))


def write_csv(records: list[dict], path: str) -> None:
    """엑셀에서 한글이 안 깨지도록 utf-8-sig로 저장한다."""
    if not records:
        return
    with open(path, "w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows(records)


def load_config() -> tuple[str, str, str, bool]:
    """.env에서 접속 정보를 로드한다 (누락 시 명확한 에러).

    Returns:
        ``(host, user, password, insecure)`` 튜플.

    Raises:
        SystemExit: VCENTER_HOST/VCENTER_USER/VCENTER_PASSWORD 중 하나라도
            비어 있으면 안내 메시지와 함께 종료한다.
    """
    load_env()
    host = os.getenv("VCENTER_HOST")
    user = os.getenv("VCENTER_USER")
    password = os.getenv("VCENTER_PASSWORD")
    # and 체인으로 검사해야 이후 코드에서 None이 아닌 str로 타입이 좁혀진다(정적 검사 통과).
    if not (host and user and password):
        sys.exit("VCENTER_HOST / VCENTER_USER / VCENTER_PASSWORD를 .env에 설정하세요. "
                 "(.env.example을 복사해 .env로 만든 뒤 값을 채우면 됩니다.)")
    insecure = os.getenv("VCENTER_INSECURE", "true").lower() in ("1", "true", "yes")
    return host, user, password, insecure


def main() -> None:
    parser = argparse.ArgumentParser(description="vCenter VM 인벤토리 수집 (읽기 전용, 의존성 0)")
    parser.add_argument("--details", action="store_true",
                        help="게스트 IP/호스트명까지 조회 (VMware Tools 필요, 느림)")
    parser.add_argument("--csv", metavar="PATH", help="결과를 CSV로도 저장")
    args = parser.parse_args()

    host, user, password, insecure = load_config()
    print(f"vCenter 접속 중: {host} ...", file=sys.stderr)
    try:
        token = login(host, user, password, insecure)
        records = collect_vms(host, token, insecure, args.details)
    except error.HTTPError as e:
        hint = "인증 실패 — 계정/비번 확인" if e.code == 401 else "URL/권한/스키마(/api vs /rest) 확인"
        sys.exit(f"API 오류 {e.code}: {e.reason} ({hint})")
    except error.URLError as e:
        sys.exit(f"접속 실패: {e.reason} (VCENTER_HOST/네트워크/인증서 확인)")
    except json.JSONDecodeError:
        sys.exit("응답을 JSON으로 해석하지 못했습니다 — vCenter가 아닌 "
                 "프록시/로그인 페이지 응답일 수 있습니다 (VCENTER_HOST 확인).")

    print_table(records)
    if args.csv:
        if records:
            write_csv(records, args.csv)
            print(f"\nCSV 저장: {args.csv}", file=sys.stderr)
        else:
            print("\nCSV 미저장: 수집된 VM이 없습니다.", file=sys.stderr)


if __name__ == "__main__":
    main()
