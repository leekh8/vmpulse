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
    python vcenter_inventory.py --tools          # 켜진 VM의 VMware Tools 상태와 판정
    python vcenter_inventory.py --csv out.csv
"""
from __future__ import annotations

import argparse
import base64
import csv
import http.client
import json
import os
import re
import ssl
import sys
from typing import Any
from urllib import request, error
from urllib.parse import quote

# 요청 하나가 응답 없이 기다리는 최대 시간(초). 없으면 멈춘 vCenter에서 영원히 대기한다.
DEFAULT_TIMEOUT = 30

# 호스트명, IPv4, [IPv6] + 선택 포트만 허용한다. '/', '@', '?', '#' 이 섞이면 URL 경로나
# 접속 대상(userinfo@host)이 바뀌므로 설정 단계에서 막는다.
_HOST_RE = re.compile(r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(?::\d{1,5})?$")

# 스프레드시트가 수식으로 해석하는 첫 글자(OWASP CSV Injection).
_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def read_env(path: str) -> dict[str, str]:
    """.env 파일을 dict로 읽는다(환경변수는 건드리지 않는다). 파일이 없으면 빈 dict."""
    values: dict[str, str] = {}
    if not os.path.exists(path):
        return values
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key, value = key.strip(), value.strip()
            if not key:
                continue
            # KEY="value" / KEY='value' 의 바깥 따옴표는 값이 아니다(비밀번호에 따옴표가 붙어 인증 실패).
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            values[key] = value
    return values


def load_env(path: str = ".env") -> None:
    """.env를 표준 라이브러리만으로 파싱해 환경변수로 주입한다(python-dotenv 불필요).
    이미 있는 환경변수가 이긴다."""
    for key, value in read_env(path).items():
        os.environ.setdefault(key, value)


def _ssl_context(insecure: bool, cafile: str | None = None) -> ssl.SSLContext:
    """TLS 컨텍스트를 만든다.

    기본은 시스템 CA로 인증서와 호스트명을 검증한다. ``cafile``을 주면 그 CA 번들로
    검증한다(사내 CA, 자체 서명 인증서를 검증한 채로 쓰는 방법). ``insecure=True``일
    때만 검증을 끈다.
    """
    if insecure:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=cafile)


class _NoRedirect(request.HTTPRedirectHandler):
    """리다이렉트를 따라가지 않는다.

    urllib은 리다이렉트할 때 Authorization, vmware-api-session-id 헤더를 새 주소로
    그대로 보낸다(다른 호스트여도). 자격증명이 담긴 요청이므로 리다이렉트는 오류로 처리한다.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise error.HTTPError(req.full_url, code, f"리다이렉트 거부 -> {newurl}", headers, fp)


def _open(req: request.Request, ctx: ssl.SSLContext, timeout: float = DEFAULT_TIMEOUT) -> Any:
    """리다이렉트를 막고 타임아웃을 건 채로 요청을 보내고 JSON 본문을 반환한다(빈 본문은 None)."""
    opener = request.build_opener(request.HTTPSHandler(context=ctx), _NoRedirect)
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read()
    return json.loads(body.decode("utf-8")) if body else None


def login(host: str, user: str, password: str, ctx: ssl.SSLContext) -> str:
    """세션을 생성하고 API 세션 토큰을 반환한다.

    Args:
        host: vCenter 호스트(FQDN/IP).
        user: 로그인 계정 (예: administrator@vsphere.local).
        password: 계정 비밀번호.
        ctx: ``_ssl_context``로 만든 TLS 컨텍스트.

    Returns:
        이후 요청의 ``vmware-api-session-id`` 헤더에 쓸 세션 토큰 문자열.

    Raises:
        urllib.error.HTTPError: 인증 실패(401) 등 HTTP 오류.
        urllib.error.URLError: 접속/네트워크/인증서 오류.
        ValueError: 응답이 세션 토큰 문자열이 아닐 때.
    """
    url = f"https://{host}/api/session"
    cred = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = request.Request(url, method="POST", headers={"Authorization": f"Basic {cred}"})
    token = _open(req, ctx)
    if not isinstance(token, str) or not token:
        raise ValueError("세션 응답이 토큰 문자열이 아닙니다")
    return token


def logout(host: str, token: str, ctx: ssl.SSLContext) -> None:
    """세션을 삭제한다. 실패해도 예외를 내지 않는다(세션은 서버 유휴 타임아웃으로도 만료된다)."""
    req = request.Request(f"https://{host}/api/session", method="DELETE",
                          headers={"vmware-api-session-id": token})
    try:
        _open(req, ctx)
    except (OSError, http.client.HTTPException, ValueError):
        pass


def api_get(host: str, path: str, token: str, ctx: ssl.SSLContext) -> Any:
    """세션 토큰으로 GET 요청을 보내고 JSON을 반환한다."""
    req = request.Request(f"https://{host}{path}",
                          headers={"vmware-api-session-id": token})
    return _open(req, ctx)


def assess_health(power_state: str) -> str:
    """전원 상태로 1차 헬스를 판정한다.

    REST 목록 API는 전원 상태까지만 준다. VMware Tools 기반 판정은
    ``assess_tools``가 따로 ``tools_health`` 칸에 낸다(``--tools``).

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


# VMware Tools 판정. 근거 문서(vSphere Automation API, GET /api/vcenter/vm/{vm}/tools):
#   https://developer.broadcom.com/xapis/vsphere-automation-api/8.0.3/vcenter/api/vcenter/vm/vm/tools/get/
#   https://developer.broadcom.com/xapis/vsphere-automation-api/8.0.3/vcenter/data-structures/Vm_Tools_Info/
# run_state(필수): NOT_RUNNING / RUNNING / EXECUTING_SCRIPTS
# version_status(선택, 알 때만 온다): NOT_INSTALLED / CURRENT / UNMANAGED / TOO_OLD_UNSUPPORTED /
#   SUPPORTED_OLD / SUPPORTED_NEW / TOO_NEW / BLACKLISTED
TOOLS_OK = "OK"
TOOLS_NOT_INSTALLED = "TOOLS_NOT_INSTALLED"
TOOLS_NOT_RUNNING = "TOOLS_NOT_RUNNING"
TOOLS_OUTDATED = "TOOLS_OUTDATED"
TOOLS_UNSUPPORTED = "TOOLS_UNSUPPORTED"
TOOLS_UNKNOWN = "UNKNOWN"
TOOLS_NOT_APPLICABLE = "N/A"   # 켜져 있지 않은 VM. Tools가 돌 수 없으므로 조회하지 않는다.

_RUNNING_STATES = {"RUNNING", "EXECUTING_SCRIPTS"}
# UNMANAGED = open-vm-tools 처럼 게스트 OS 패키지로 관리되는 Tools. 버전 비교 대상이 아니다.
_VERSION_OK = {"CURRENT", "UNMANAGED", "SUPPORTED_NEW"}
_VERSION_OUTDATED = {"SUPPORTED_OLD"}
# 지원 범위 밖이거나(TOO_OLD_UNSUPPORTED, TOO_NEW) 심각한 버그가 알려진 버전(BLACKLISTED).
_VERSION_UNSUPPORTED = {"TOO_OLD_UNSUPPORTED", "TOO_NEW", "BLACKLISTED"}
_VERSION_KNOWN = {"NOT_INSTALLED"} | _VERSION_OK | _VERSION_OUTDATED | _VERSION_UNSUPPORTED


def assess_tools(power_state: str, run_state: str, version_status: str) -> str:
    """VMware Tools 상태로 VM 헬스를 판정한다.

    Args:
        power_state: vCenter 전원 상태.
        run_state: Tools.Info.run_state. 조회 실패나 값 없음은 빈 문자열.
        version_status: Tools.Info.version_status. 문서상 선택 필드라 빈 문자열일 수 있다.

    Returns:
        ``OK`` / ``TOOLS_NOT_INSTALLED`` / ``TOOLS_NOT_RUNNING`` / ``TOOLS_OUTDATED`` /
        ``TOOLS_UNSUPPORTED`` / ``UNKNOWN`` 중 하나. 켜진 VM이 아니면 ``N/A``.
        모르는 값(이후 API 버전에서 추가된 enum 등)은 OK로 넘기지 않고 ``UNKNOWN``이다.
    """
    if power_state != "POWERED_ON":
        return TOOLS_NOT_APPLICABLE
    # run_state는 필수 필드다. 없거나 모르는 값이면 응답을 믿지 않는다.
    if run_state != "NOT_RUNNING" and run_state not in _RUNNING_STATES:
        return TOOLS_UNKNOWN
    if version_status and version_status not in _VERSION_KNOWN:
        return TOOLS_UNKNOWN
    if version_status == "NOT_INSTALLED":
        return TOOLS_NOT_INSTALLED
    if run_state == "NOT_RUNNING":
        return TOOLS_NOT_RUNNING
    if version_status in _VERSION_UNSUPPORTED:
        return TOOLS_UNSUPPORTED
    if version_status in _VERSION_OUTDATED:
        return TOOLS_OUTDATED
    # version_status는 "알 때만" 오는 선택 필드다. Tools가 돌고 있으면 heartbeat 기준으로는 정상이다.
    return TOOLS_OK


def _vm_path(vm_id: Any, suffix: str) -> str | None:
    """``/api/vcenter/vm/{vm_id}{suffix}`` 경로를 만든다. 쓸 수 없는 vm_id면 None.

    vm_id는 서버 응답 값이다. 경로 한 칸으로만 쓰이도록 '/', '?' 등을 인코딩하고,
    인코딩해도 그대로 남는 '.', '..'(상위 경로로 해석될 수 있다)와 UTF-8로 인코딩할 수 없는
    값(짝 없는 서로게이트)은 거부한다. 거부된 VM은 호출부에서 그 VM만 빈값으로 남는다.
    """
    if not isinstance(vm_id, str) or vm_id in ("", ".", ".."):
        return None
    try:
        return f"/api/vcenter/vm/{quote(vm_id, safe='')}{suffix}"
    except UnicodeEncodeError:
        return None


def _tools_info(host: str, vm_id: str, token: str, ctx: ssl.SSLContext) -> tuple[str, str]:
    """GET /api/vcenter/vm/{vm}/tools 로 (run_state, version_status)를 조회한다.

    실패(404, 타임아웃, 잘못된 응답 등)하면 그 VM만 ``("", "")``로 두고 계속한다.
    필드 형식이 문서와 다르면(run_state가 문자열이 아님, version_status가 null도 문자열도
    아님) 응답 전체를 버린다. 형식이 틀린 응답으로 확정 판정을 내지 않기 위해서다.
    """
    path = _vm_path(vm_id, "/tools")
    if path is None:
        return "", ""
    try:
        data = api_get(host, path, token, ctx)
    except (OSError, http.client.HTTPException, ValueError):
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    run_state = data.get("run_state")
    version_status = data.get("version_status")
    if not isinstance(run_state, str):
        return "", ""
    if version_status is None:   # 선택 필드: 서버가 모르면 빠지거나 null
        version_status = ""
    elif not isinstance(version_status, str):
        return "", ""
    return run_state, version_status


def collect_vms(host: str, token: str, ctx: ssl.SSLContext, details: bool,
                tools: bool = False) -> list[dict]:
    """전체 VM을 조회해 레코드 목록으로 반환한다.

    Args:
        host: vCenter 호스트(FQDN/IP).
        token: ``login``으로 받은 세션 토큰.
        ctx: ``_ssl_context``로 만든 TLS 컨텍스트.
        details: True면 VM별 게스트 IP/호스트명까지 추가 조회한다(느림, Tools 필요).
        tools: True면 켜진 VM마다 VMware Tools 상태를 조회해 ``tools_health``를 판정한다.
            False면 tools 세 칸은 빈 문자열이다(CSV 열 구성은 같다).

    Returns:
        VM별 dict 레코드 리스트(vm_id/name/power_state/cpu/memory_mib/
        ip_address/guest_hostname/health/tools_run_state/tools_version_status/
        tools_health 키).

    Raises:
        urllib.error.HTTPError: 목록 조회 HTTP 오류.
        urllib.error.URLError: 접속/네트워크 오류.
        ValueError: 목록 응답이 VM 객체 배열이 아닐 때.
    """
    vms = api_get(host, "/api/vcenter/vm", token, ctx)
    if not isinstance(vms, list) or not all(isinstance(vm, dict) for vm in vms):
        raise ValueError("VM 목록 응답이 객체 배열이 아닙니다")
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
            "tools_run_state": "",
            "tools_version_status": "",
            "tools_health": "",
        }
        if tools:
            power_state = rec["power_state"]
            if power_state == "POWERED_ON":
                rec["tools_run_state"], rec["tools_version_status"] = _tools_info(
                    host, vm.get("vm", ""), token, ctx
                )
            rec["tools_health"] = assess_tools(
                power_state, rec["tools_run_state"], rec["tools_version_status"]
            )
        if details:
            rec["ip_address"], rec["guest_hostname"] = _guest_identity(
                host, vm.get("vm", ""), token, ctx
            )
        records.append(rec)
    return records


def _guest_identity(host: str, vm_id: str, token: str, ctx: ssl.SSLContext) -> tuple[str, str]:
    """게스트 IP/호스트명을 조회한다 (VMware Tools 필요 — 없으면 빈값)."""
    path = _vm_path(vm_id, "/guest/identity")
    if path is None:
        return "", ""
    try:
        data = api_get(host, path, token, ctx)
    except (OSError, http.client.HTTPException, ValueError):
        # Tools 미설치/미실행, 타임아웃, 잘못된 응답 등이면 해당 VM만 건너뛴다.
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    return str(data.get("ip_address") or ""), str(data.get("host_name") or "")


def summarize(records: list[dict], key: str = "health") -> str:
    """``key`` 값별 개수 요약 문자열 (예: running=12  stopped=3). 빈 값은 세지 않는다."""
    counts: dict[str, int] = {}
    for r in records:
        value = r.get(key, "")
        if value == "":
            continue
        counts[value] = counts.get(value, 0) + 1
    return "  ".join(f"{k}={v}" for k, v in sorted(counts.items()))


def print_table(records: list[dict], by_vcenter: bool = False) -> None:
    """수집 결과를 콘솔에 정렬된 표로 출력한다. ``by_vcenter`` 면 vCenter 열과 대수 요약을 붙인다."""
    with_tools = any(r.get("tools_health") for r in records)
    cols = [("vcenter", 22)] if by_vcenter else []
    cols += [("name", 28), ("power_state", 12), ("health", 9)]
    if with_tools:
        cols.append(("tools_health", 19))
    cols += [("ip_address", 16), ("vm_id", 12)]
    header = "  ".join(f"{t:<{w}}" for t, w in cols)
    print(header)
    print("-" * len(header))
    for r in sorted(records, key=lambda x: (x.get("vcenter", ""), x["health"], x["name"])):
        print("  ".join(f"{str(r.get(c, ''))[:w]:<{w}}" for c, w in cols))
    print(f"\n총 {len(records)}대  |  " + summarize(records))
    if by_vcenter:
        print("vCenter  |  " + summarize(records, "vcenter"))
    if with_tools:
        print("Tools  |  " + summarize(records, "tools_health"))


def csv_safe(value: Any) -> Any:
    """스프레드시트가 수식으로 실행하지 않도록 문자열 셀 앞에 작은따옴표를 붙인다.

    VM 이름은 vCenter 사용자가, 게스트 호스트명은 게스트 OS가 정하는 값이라 믿을 수 없다.
    ``=HYPERLINK(...)`` 같은 값이 그대로 들어가면 CSV를 연 사람의 엑셀에서 실행된다.
    앞쪽 공백 뒤에 오는 수식 문자도 막는다. 문자열이 아닌 값(cpu 개수 등)은 그대로 둔다.
    """
    if isinstance(value, str) and value.lstrip(" ").startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


def write_csv(records: list[dict], path: str) -> None:
    """엑셀에서 한글이 안 깨지도록 utf-8-sig로 저장한다. 문자열 셀은 ``csv_safe``를 거친다."""
    if not records:
        return
    # 짝 없는 서로게이트(JSON의 "\ud800" 등)는 UTF-8로 못 쓴다. 파일이 반쯤 쓰이다 멈추지 않게
    # 역슬래시 표기 그대로 남긴다.
    with open(path, "w", newline="", encoding="utf-8-sig", errors="backslashreplace") as f:
        writer = csv.DictWriter(f, fieldnames=list(records[0].keys()))
        writer.writeheader()
        writer.writerows({k: csv_safe(v) for k, v in r.items()} for r in records)


def load_config(path: str = ".env",
                file_only: bool = False) -> tuple[str, str, str, bool, str | None]:
    """.env에서 접속 정보를 로드한다 (누락 시 명확한 에러).

    Args:
        path: 읽을 .env 파일.
        file_only: True면 그 파일의 값만 쓴다. vCenter 여러 대를 돌릴 때 켠다.
            환경변수를 섞으면 첫 파일 값이나 셸의 값이 다른 vCenter에 새어 들어간다.

    Returns:
        ``(host, user, password, insecure, cafile)`` 튜플.

    Raises:
        SystemExit: VCENTER_HOST/VCENTER_USER/VCENTER_PASSWORD 중 하나라도
            비어 있거나 VCENTER_HOST 형식이 잘못됐으면 안내 메시지와 함께 종료한다.
    """
    if file_only:
        if not os.path.isfile(path):
            sys.exit(f"설정 파일이 없습니다: {path}")
        values = read_env(path)
        get = values.get
    else:
        load_env(path)
        get = os.getenv
    host = get("VCENTER_HOST")
    user = get("VCENTER_USER")
    password = get("VCENTER_PASSWORD")
    # and 체인으로 검사해야 이후 코드에서 None이 아닌 str로 타입이 좁혀진다(정적 검사 통과).
    if not (host and user and password):
        sys.exit(f"VCENTER_HOST / VCENTER_USER / VCENTER_PASSWORD를 {path}에 설정하세요. "
                 "(.env.example을 복사해 만든 뒤 값을 채우면 됩니다.)")
    if not _HOST_RE.match(host):
        sys.exit("VCENTER_HOST는 호스트명 또는 IP(선택 :포트)만 적습니다. "
                 "https://, 경로, 계정@ 은 넣지 마세요.")
    # 기본은 검증한다. 끄려면 VCENTER_INSECURE=true 를 명시해야 한다.
    insecure = (get("VCENTER_INSECURE") or "false").strip().lower() in ("1", "true", "yes")
    cafile = get("VCENTER_CA_FILE") or None
    if cafile and not os.path.isfile(cafile):
        sys.exit(f"VCENTER_CA_FILE 파일이 없습니다: {cafile}")
    return host, user, password, insecure, cafile


def main() -> None:
    parser = argparse.ArgumentParser(description="vCenter VM 인벤토리 수집 (읽기 전용, 의존성 0)")
    parser.add_argument("--details", action="store_true",
                        help="게스트 IP/호스트명까지 조회 (VMware Tools 필요, 느림)")
    parser.add_argument("--tools", action="store_true",
                        help="켜진 VM의 VMware Tools 실행, 버전 상태를 조회해 판정 (VM당 요청 1건)")
    parser.add_argument("--csv", metavar="PATH", help="결과를 CSV로도 저장")
    parser.add_argument("--env", metavar="PATH", action="append",
                        help="접속 정보 파일. vCenter가 여러 대면 대마다 파일을 만들어 여러 번 준다 "
                             "(예: --env vc1.env --env vc2.env). 없으면 .env 하나")
    args = parser.parse_args()

    env_files = args.env or [".env"]
    multi = len(env_files) > 1
    records: list[dict] = []
    failed: list[str] = []
    for path in env_files:
        try:
            host, user, password, insecure, cafile = load_config(path, file_only=multi)
            got = _collect_one(host, user, password, insecure, cafile, args)
        except SystemExit as e:
            if not multi:
                raise
            # 한 대가 안 돼도 나머지는 돌린다. 실패는 끝에 모아 알리고 종료 코드 1로 끝낸다.
            failed.append(f"{path}: {e.code}")
            print(f"[실패] {path}: {e.code}", file=sys.stderr)
            continue
        records += [{"vcenter": host, **r} for r in got]

    if multi:
        print_table(records, by_vcenter=True)
    else:
        print_table(records)
    if args.csv:
        if records:
            write_csv(records, args.csv)
            print(f"\nCSV 저장: {args.csv}", file=sys.stderr)
        else:
            print("\nCSV 미저장: 수집된 VM이 없습니다.", file=sys.stderr)
    if failed:
        sys.exit(f"vCenter {len(env_files)}대 중 {len(failed)}대 실패: " + " / ".join(failed))


def _collect_one(host: str, user: str, password: str, insecure: bool, cafile: str | None,
                 args: argparse.Namespace) -> list[dict]:
    """vCenter 한 대에 로그인해 VM 목록을 모으고 세션을 닫는다. 실패하면 SystemExit."""
    if insecure:
        print("경고: VCENTER_INSECURE=true 이므로 TLS 인증서 검증을 끕니다. 중간자가 계정과 세션 "
              "토큰을 가로챌 수 있습니다. 자체 서명 인증서라면 VCENTER_CA_FILE을 쓰세요.",
              file=sys.stderr)
    ctx = _ssl_context(insecure, cafile)
    print(f"vCenter 접속 중: {host} ...", file=sys.stderr)
    token = None
    try:
        token = login(host, user, password, ctx)
        records = collect_vms(host, token, ctx, args.details, args.tools)
    except error.HTTPError as e:
        hint = "인증 실패 — 계정/비번 확인" if e.code == 401 else "URL/권한/스키마(/api vs /rest) 확인"
        sys.exit(f"API 오류 {e.code}: {e.reason} ({hint})")
    except error.URLError as e:
        sys.exit(f"접속 실패: {e.reason} (VCENTER_HOST/네트워크/인증서 확인)")
    except (OSError, http.client.HTTPException) as e:
        # 응답 읽기 중 타임아웃, 연결 끊김 등은 URLError로 감싸지지 않고 그대로 올라온다.
        sys.exit(f"통신 오류: {type(e).__name__}: {e} (네트워크/타임아웃 확인)")
    except ValueError as e:
        # JSONDecodeError, UnicodeDecodeError, 응답 형태 불일치 모두 ValueError 하위다.
        sys.exit(f"응답을 해석하지 못했습니다: {e}. vCenter가 아닌 "
                 "프록시/로그인 페이지 응답일 수 있습니다 (VCENTER_HOST 확인).")
    finally:
        if token:
            logout(host, token, ctx)
    return records


if __name__ == "__main__":
    main()
