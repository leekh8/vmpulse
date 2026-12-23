"""vCenter, ESXi VM 인벤토리 수집 (읽기 전용, 외부 의존성 0).

Python 표준 라이브러리(urllib, xml)만 쓴다. pip install이 필요 없다. pyvmomi 같은 SDK를
쓰지 않으므로 어떤 패키지도 설치하지 않는다. 이 단계에서는 외부 저장소(구글 시트 등)에
아무것도 쓰지 않는다.

접속 대상에 따라 두 경로를 쓴다.
    vCenter: vSphere Automation REST API (/api, vSphere 7.0 U2+). 더 구버전이면
        /rest/com/vmware/... 경로를 써야 한다(README 참고).
    단독 ESXi: REST API가 없으므로 vSphere Web Services(vim25 SOAP, /sdk)를 쓴다.
기본은 인증 없는 RetrieveServiceContent 응답의 about.apiType 으로 자동 선택한다
(VCENTER_API=auto|rest|soap).

접속 정보는 .env에서 로드한다(.env.example 참고). 코드에는 어떤 환경
특정 값도 하드코딩하지 않는다.

사용:
    python vcenter_inventory.py                  # VM 목록 + 전원 상태
    python vcenter_inventory.py --details        # 게스트 IP/호스트명까지 (Tools 필요, 느림)
    python vcenter_inventory.py --tools          # 켜진 VM의 VMware Tools 상태와 판정
    python vcenter_inventory.py --csv out.csv
    python vcenter_inventory.py --json out.json  # '-' 면 표 대신 표준 출력
    python vcenter_inventory.py --diff last.csv --csv last.csv   # 지난 결과와 비교 후 갱신
    python vcenter_inventory.py --tools --fail-on-issues          # 문제 VM이 있으면 종료 코드 3
    python vcenter_inventory.py --env a.env --env b.env   # 여러 대
    python vcenter_inventory.py --show-cert      # 인증서 확인 후 종료(로그인 안 함)
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import hmac
import http.client
import http.cookies
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, NamedTuple, TextIO
from urllib import request, error
from urllib.parse import quote
from xml.parsers import expat
from xml.sax.saxutils import escape, quoteattr

# 요청 하나가 응답 없이 기다리는 최대 시간(초). 없으면 멈춘 vCenter에서 영원히 대기한다.
DEFAULT_TIMEOUT = 30

# REST(JSON) 응답 하나의 최대 크기. VM 4000대 목록도 1 MiB 안팎이다. 넘으면 읽기를 멈춘다
# (프록시나 고장 난 서버가 끝없는 본문을 보내도 메모리를 다 쓰지 않게).
MAX_JSON_RESPONSE = 16 * 1024 * 1024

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
        if values.get("VCENTER_PASSWORD"):
            _warn_if_shared(path, os.fstat(f.fileno()).st_mode)
    return values


def _mode_is_shared(mode: int) -> bool:
    """POSIX 권한에 그룹이나 다른 계정 비트가 하나라도 있으면 True (ssh 개인키 검사와 같은 기준)."""
    return bool(mode & 0o077)


def _warn_if_shared(path: str, mode: int) -> None:
    """비밀번호가 든 설정 파일에 그룹, 다른 계정 권한이 있으면 경고만 한다(실행은 계속).

    읽기뿐 아니라 쓰기도 본다. 남이 고칠 수 있으면 VCENTER_HOST를 바꿔 계정을 다른 곳으로 보낼 수
    있기 때문이다. Windows의 권한 비트는 ACL을 반영하지 않으므로 POSIX에서만 본다.
    """
    if os.name == "posix" and _mode_is_shared(mode):
        print(f"경고: {_printable(path)} 에 비밀번호가 있는데 그룹이나 다른 계정에 권한이 있습니다 "
              f"(권한 {oct(mode & 0o777)}). chmod 600 을 권합니다.", file=sys.stderr)


def load_env(path: str = ".env") -> None:
    """.env를 표준 라이브러리만으로 파싱해 환경변수로 주입한다(python-dotenv 불필요).
    이미 있는 환경변수가 이긴다."""
    for key, value in read_env(path).items():
        os.environ.setdefault(key, value)


def _ssl_context(insecure: bool, cafile: str | None = None,
                 pin_sha256: str | None = None) -> ssl.SSLContext:
    """TLS 컨텍스트를 만든다.

    기본은 시스템 CA로 인증서와 호스트명을 검증한다. ``cafile``을 주면 그 CA 번들로
    검증한다(사내 CA, 자체 서명 인증서를 검증한 채로 쓰는 방법). ``pin_sha256``을 주면
    체인, 호스트명 검증 대신 서버 leaf 인증서의 SHA-256 지문을 비교한다(``insecure``,
    ``cafile``보다 우선한다). ``insecure=True``일 때만 검증을 끈다.
    """
    if pin_sha256:
        return _PinnedContext.create(pin_sha256)
    if insecure:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=cafile)


def normalize_fingerprint(value: str) -> str | None:
    """SHA-256 지문 문자열을 소문자 hex 64자로 바꾼다. 형식이 틀리면 None.

    콜론, 공백은 있어도 되고 대소문자는 가리지 않는다(브라우저, openssl 출력 그대로 붙여 넣기).
    """
    hexstr = re.sub(r"[\s:]", "", value).lower()
    return hexstr if re.fullmatch(r"[0-9a-f]{64}", hexstr) else None


def format_fingerprint(hexstr: str) -> str:
    """``ab12...`` 를 ``AB:12:...`` 로 표시한다."""
    return ":".join(hexstr[i:i + 2] for i in range(0, len(hexstr), 2)).upper()


class CertPinMismatch(ssl.SSLCertVerificationError):
    """서버 인증서 지문이 VCENTER_CERT_SHA256 과 다르다. 요청은 한 바이트도 보내지 않았다."""


class _PinnedContext(ssl.SSLContext):
    """핸드셰이크 직후 leaf 인증서 SHA-256 지문을 비교하는 TLS 컨텍스트.

    http.client는 연결마다 ``context.wrap_socket``을 부르고, 핸드셰이크가 끝난 소켓에
    요청을 쓴다. 여기서 지문을 비교하고 다르면 소켓을 닫고 예외를 내므로 요청 바이트
    (자격증명, 세션 쿠키 포함)는 나가지 않는다. 로그인, 조회, 로그아웃, REST, SOAP
    모두 같은 컨텍스트를 쓰므로 모든 연결에 적용된다. 체인 검증과 호스트명 검사는
    끄고 지문 비교가 그 자리를 대신한다(VMCA가 발급한 ESXi 인증서처럼 루트를 받을 수
    없는 경우를 위한 방법이다).
    """

    pin_sha256: str = ""

    @classmethod
    def create(cls, pin_sha256: str) -> "_PinnedContext":
        pin = normalize_fingerprint(pin_sha256)
        if pin is None:
            raise ValueError("인증서 지문은 SHA-256 hex 64자여야 합니다")
        ctx = cls(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.pin_sha256 = pin
        return ctx

    def wrap_socket(self, *args: Any, **kwargs: Any) -> ssl.SSLSocket:  # type: ignore[override]
        ssock = super().wrap_socket(*args, **kwargs)
        try:
            der = ssock.getpeercert(binary_form=True)
        except (OSError, ValueError):
            der = None
        observed = hashlib.sha256(der).hexdigest() if der else ""
        if not observed or not hmac.compare_digest(observed, self.pin_sha256):
            ssock.close()
            shown = format_fingerprint(observed) if observed else "(인증서 없음)"
            raise CertPinMismatch(
                f"인증서 지문 불일치. 기대 {format_fingerprint(self.pin_sha256)}, "
                f"실제 {shown}. 요청을 보내지 않았습니다. 인증서 교체인지 중간자인지 다른 경로"
                "(ESXi Shell의 /etc/vmware/ssl/rui.crt 등)로 확인한 뒤에만 VCENTER_CERT_SHA256을 갱신하세요.")
        return ssock


def _split_host(host: str) -> tuple[str, int]:
    """``host``, ``host:port``, ``[v6]``, ``[v6]:port`` 를 (호스트, 포트)로 나눈다. 기본 443."""
    m = re.fullmatch(r"\[([0-9A-Fa-f:.]+)\](?::(\d{1,5}))?", host)
    if m:
        name, port = m.group(1), m.group(2)
    elif ":" in host:
        name, port = host.rsplit(":", 1)
    else:
        name, port = host, None
    port_num = int(port) if port else 443
    if not 0 < port_num < 65536:
        raise ValueError(f"포트 범위 밖: {port_num}")
    return name, port_num


def fetch_peer_cert(host: str, timeout: float = DEFAULT_TIMEOUT) -> bytes:
    """TLS 핸드셰이크만 하고 서버가 내민 leaf 인증서(DER)를 반환한다. HTTP 요청은 보내지 않는다."""
    name, port = _split_host(host)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # 보여주기만 한다. 신뢰 판단은 사람이 다른 경로로 한다.
    with socket.create_connection((name, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=name) as ssock:
            der = ssock.getpeercert(binary_form=True)
    if not der:
        raise ValueError("서버가 인증서를 보내지 않았습니다")
    return der


def describe_cert(der: bytes) -> dict:
    """DER 인증서를 ``ssl.getpeercert()`` 형태의 dict로 푼다. 풀 수 없으면 빈 dict.

    표준 라이브러리에 공개된 DER 해석기가 없어 CPython 내부 ``_ssl._test_decode_cert``
    (PEM 파일 경로를 받는다)를 쓴다. 없는 빌드에서는 지문만 표시한다.
    """
    decode = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decode is None:
        return {}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        return decode(path)
    except (OSError, ValueError, ssl.SSLError):
        return {}
    finally:
        os.unlink(path)


def _printable(value: Any, limit: int = 300) -> str:
    """서버가 정한 문자열을 터미널에 찍기 전에 제어문자(줄바꿈, ESC 등)를 ``?``로 바꾸고 자른다."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", str(value))[:limit]


def _fmt_name(name: Any) -> str:
    """getpeercert()의 subject/issuer(RDN 튜플의 튜플)를 ``CN=..., DC=...`` 로."""
    short = {"commonName": "CN", "domainComponent": "DC", "organizationName": "O",
             "organizationalUnitName": "OU", "countryName": "C", "localityName": "L",
             "stateOrProvinceName": "ST", "emailAddress": "emailAddress"}
    try:
        return _printable(", ".join(f"{short.get(k, k)}={v}" for rdn in name for k, v in rdn))
    except (TypeError, ValueError):
        return ""


def show_cert(host: str, pin: str | None = None) -> str:
    """서버 인증서의 주체, 발급자, SAN, 유효기간, SHA-256 지문을 사람이 읽을 문자열로 만든다."""
    der = fetch_peer_cert(host)
    fp = hashlib.sha256(der).hexdigest()
    info = describe_cert(der)
    lines = [f"host        {host}"]
    if info:
        san = _printable(", ".join(f"{k}:{v}" for k, v in info.get("subjectAltName", ())))
        lines += [f"subject     {_fmt_name(info.get('subject', ()))}",
                  f"issuer      {_fmt_name(info.get('issuer', ()))}",
                  f"SAN         {san or '(없음)'}",
                  f"notBefore   {_printable(info.get('notBefore', ''))}"]
        not_after = _printable(info.get("notAfter", ""))
        try:
            days = int((ssl.cert_time_to_seconds(not_after) - time.time()) // 86400)
            lines.append(f"notAfter    {not_after}  (남은 {days}일)")
        except (ValueError, TypeError):
            lines.append(f"notAfter    {not_after}")
    else:
        lines.append("(인증서 내용을 풀지 못해 지문만 표시합니다)")
    lines.append(f"SHA-256     {format_fingerprint(fp)}")
    if pin:
        lines.append("pin         " + ("일치" if hmac.compare_digest(fp, pin) else "불일치"))
    lines += ["",
              "이 지문을 네트워크 밖의 다른 경로(ESXi Shell에서 /etc/vmware/ssl/rui.crt 의 지문, "
              "vCenter의 호스트 인증서 정보 등)로 대조한 뒤에만 .env에 넣으세요:",
              f"VCENTER_CERT_SHA256={format_fingerprint(fp)}"]
    return "\n".join(lines)


class _NoRedirect(request.HTTPRedirectHandler):
    """리다이렉트를 따라가지 않는다.

    urllib은 리다이렉트할 때 Authorization, vmware-api-session-id 헤더를 새 주소로
    그대로 보낸다(다른 호스트여도). 자격증명이 담긴 요청이므로 리다이렉트는 오류로 처리한다.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise error.HTTPError(req.full_url, code, f"리다이렉트 거부 -> {newurl}", headers, fp)


def _open(req: request.Request, ctx: ssl.SSLContext, timeout: float = DEFAULT_TIMEOUT) -> Any:
    """리다이렉트를 막고 타임아웃을 건 채로 요청을 보내고 JSON 본문을 반환한다(빈 본문은 None).

    본문이 ``MAX_JSON_RESPONSE``를 넘으면 ValueError(넘는 부분은 읽지 않는다).
    """
    opener = request.build_opener(request.HTTPSHandler(context=ctx), _NoRedirect)
    with opener.open(req, timeout=timeout) as resp:
        body = resp.read(MAX_JSON_RESPONSE + 1)
    if len(body) > MAX_JSON_RESPONSE:
        raise ValueError("REST 응답이 너무 큽니다")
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


# 종료 코드: 0 정상, 1 설정, 접속 오류나 대상 실패, 2 인자 오류(argparse), 3 --fail-on-issues 에서 문제 VM.
EXIT_ISSUES = 3
_TOOLS_PROBLEMS = frozenset({TOOLS_NOT_INSTALLED, TOOLS_NOT_RUNNING, TOOLS_OUTDATED,
                             TOOLS_UNSUPPORTED, TOOLS_UNKNOWN})


def find_issues(records: list[dict]) -> list[dict]:
    """조치가 필요한 VM. 전원 상태를 모름(health=unknown)이거나 Tools 판정이 OK, N/A가 아닌 것.

    꺼진 VM(stopped)은 문제로 보지 않는다. Tools 판정은 ``--tools``로 돈 실행에만 있다.
    """
    return [r for r in records
            if r.get("health") == "unknown" or r.get("tools_health") in _TOOLS_PROBLEMS]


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


# ---------------------------------------------------------------------------
# vSphere Web Services (vim25 SOAP) 백엔드: 단독 ESXi용
#
# 요소, 속성 이름의 근거(vSphere Web Services API 7.0 레퍼런스):
#   ServiceInstance.RetrieveServiceContent (System.Anonymous, 인증 불필요)
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.ServiceInstance.html
#   AboutInfo.apiType = "HostAgent" | "VirtualCenter"
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.AboutInfo.html
#   SessionManager.Login(_this, userName, password, locale?), Logout(_this), 실패 시 InvalidLogin
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.SessionManager.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.fault.InvalidLogin.html
#   ViewManager.CreateContainerView(_this, container, type[], recursive)
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.view.ViewManager.html
#   ContainerView(ManagedObjectView).view, View.DestroyView(_this)
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.view.ContainerView.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.view.View.html
#   PropertyCollector.RetrievePropertiesEx(_this, specSet[], options),
#   ContinueRetrievePropertiesEx(_this, token)
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.html
#   WSDL 순서: PropertyFilterSpec(propSet, objectSet), PropertySpec(type, all, pathSet),
#   ObjectSpec(obj, skip, selectSet), TraversalSpec(name, type, path, skip, selectSet),
#   RetrieveResult(objects[], token?), ObjectContent(obj, propSet[], missingSet[]),
#   DynamicProperty(name, val), RetrieveOptions.maxObjects
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.FilterSpec.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.PropertySpec.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.ObjectSpec.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.TraversalSpec.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.RetrieveResult.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.ObjectContent.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.DynamicProperty.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vmodl.query.PropertyCollector.RetrieveOptions.html
#   VM 속성: name, runtime.powerState, config.hardware.numCPU / memoryMB,
#   guest.ipAddress / hostName / toolsRunningStatus / toolsVersionStatus2
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.VirtualMachine.PowerState.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.vm.VirtualHardware.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.vm.GuestInfo.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.vm.GuestInfo.ToolsRunningStatus.html
#     https://developer.broadcom.com/xapis/vsphere-web-services-api/7.0/vim.vm.GuestInfo.ToolsVersionStatus.html
# 세션은 로그인 응답의 Set-Cookie(vmware_soap_session)로 유지된다(메모리에만 둔다).
# 오류는 HTTP 500 + soapenv:Fault 이고 detail 아래 <XxxFault xsi:type="Xxx"> 로 온다
# (ESXi 7.0.3에 인증 없는 호출로 확인한 형태).
# ---------------------------------------------------------------------------
_SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
_VIM_NS = "urn:vim25"
_XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
_SOAP_COOKIE = "vmware_soap_session"
# 응답 하나의 최대 크기. 페이지당 VM 500대면 수백 KB 수준이라 넉넉하다. 넘으면 읽기를 멈춘다.
MAX_SOAP_RESPONSE = 16 * 1024 * 1024
_SOAP_PAGE_SIZE = 500          # RetrieveOptions.maxObjects
_SOAP_MAX_PAGES = 10000        # 토큰이 끝나지 않는 서버에서 무한 반복하지 않도록
_API_VERSION_RE = re.compile(r"^\d+(?:\.\d+){0,3}$")

_VM_PROPS = (
    "name",
    "runtime.powerState",
    "config.hardware.numCPU",
    "config.hardware.memoryMB",
    "guest.ipAddress",
    "guest.hostName",
    "guest.toolsRunningStatus",
    "guest.toolsVersionStatus2",
)

# vim25 enum 값을 REST 백엔드가 쓰는 값으로 바꾼다. 그래야 assess_health, assess_tools를 그대로 쓴다.
# 표에 없는 값은 원래 값 그대로 남기고 판정은 unknown / UNKNOWN 이 된다.
_POWER_MAP = {"poweredOn": "POWERED_ON", "poweredOff": "POWERED_OFF", "suspended": "SUSPENDED"}
_TOOLS_RUN_MAP = {
    "guestToolsRunning": "RUNNING",
    "guestToolsNotRunning": "NOT_RUNNING",
    "guestToolsExecutingScripts": "EXECUTING_SCRIPTS",
}
# toolsVersionStatus2 -> REST Vm.Tools.VersionStatus. REST에는 NEED_UPGRADE가 없다.
# guestToolsNeedUpgrade는 문서상 "설치됐지만 최신이 아님"이라 SUPPORTED_OLD(TOOLS_OUTDATED)로 본다.
_TOOLS_VERSION_MAP = {
    "guestToolsNotInstalled": "NOT_INSTALLED",
    "guestToolsCurrent": "CURRENT",
    "guestToolsUnmanaged": "UNMANAGED",
    "guestToolsSupportedNew": "SUPPORTED_NEW",
    "guestToolsSupportedOld": "SUPPORTED_OLD",
    "guestToolsNeedUpgrade": "SUPPORTED_OLD",
    "guestToolsTooOld": "TOO_OLD_UNSUPPORTED",
    "guestToolsTooNew": "TOO_NEW",
    "guestToolsBlacklisted": "BLACKLISTED",
}


class SoapFault(Exception):
    """vim25 SOAP Fault. ``fault_type``은 xsi:type(예: InvalidLogin), ``message``는 faultstring."""

    def __init__(self, fault_type: str, message: str) -> None:
        super().__init__(f"{fault_type}: {message}")
        self.fault_type = fault_type
        self.message = message


class _Reject(ValueError):
    pass


def _parse_xml(data: bytes) -> ET.Element:
    """신뢰할 수 없는 XML을 파싱한다. DOCTYPE, 엔티티 선언, 외부 엔티티는 거부한다.

    ElementTree 기본 파서는 내부 엔티티 확장(billion laughs)을 막지 않으므로 expat을 직접
    만들어 DOCTYPE 자체를 거부한다. vim25 응답에는 DOCTYPE이 없다. 실패는 전부 ValueError다.
    """
    if len(data) > MAX_SOAP_RESPONSE:
        raise ValueError("SOAP 응답이 너무 큽니다")
    builder = ET.TreeBuilder()
    parser = expat.ParserCreate(namespace_separator="}")

    def name(n: str) -> str:
        return "{" + n if "}" in n else n

    def reject(*_: Any) -> None:
        raise _Reject("DOCTYPE, 엔티티 선언은 허용하지 않습니다")

    def start(tag: str, attrs: dict) -> None:
        builder.start(name(tag), {name(k): v for k, v in attrs.items()})

    parser.StartDoctypeDeclHandler = reject
    parser.EntityDeclHandler = reject
    parser.UnparsedEntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartElementHandler = start
    parser.EndElementHandler = lambda tag: builder.end(name(tag))
    parser.CharacterDataHandler = builder.data
    parser.buffer_text = True
    try:
        parser.Parse(data, True)
        root = builder.close()
    except _Reject:
        raise
    except (expat.ExpatError, AssertionError, IndexError) as e:
        # TreeBuilder는 짝이 안 맞는 태그 등에서 AssertionError/IndexError를 낼 수 있다.
        raise ValueError(f"XML 파싱 실패: {e}") from None
    return root


def _vim(tag: str) -> str:
    return f"{{{_VIM_NS}}}{tag}"


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _text(el: ET.Element | None, tag: str) -> str:
    child = el.find(_vim(tag)) if el is not None else None
    return (child.text or "") if child is not None else ""


def _read_capped(fp: Any) -> bytes:
    data = fp.read(MAX_SOAP_RESPONSE + 1)
    if len(data) > MAX_SOAP_RESPONSE:
        raise ValueError("SOAP 응답이 너무 큽니다")
    return data


def _soap_body(data: bytes) -> ET.Element:
    """Envelope에서 Body의 첫 자식을 꺼낸다. Fault면 SoapFault."""
    root = _parse_xml(data)
    if root.tag != f"{{{_SOAP_NS}}}Envelope":
        raise ValueError("SOAP Envelope가 아닙니다")
    body = root.find(f"{{{_SOAP_NS}}}Body")
    if body is None or len(body) == 0:
        raise ValueError("SOAP Body가 비어 있습니다")
    first = body[0]
    if first.tag == f"{{{_SOAP_NS}}}Fault":
        message = (first.findtext("faultstring") or "").strip()
        fault_type = "Fault"
        detail = first.find("detail")
        if detail is not None and len(detail):
            xsi_type = detail[0].get(f"{{{_XSI_NS}}}type") or ""
            fault_type = xsi_type.rsplit(":", 1)[-1] or _local(detail[0].tag).removesuffix("Fault")
        raise SoapFault(fault_type, message[:300])
    return first


def _envelope(inner: str) -> bytes:
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f'<soapenv:Envelope xmlns:soapenv="{_SOAP_NS}" xmlns:xsi="{_XSI_NS}">'
            f'<soapenv:Body>{inner}</soapenv:Body></soapenv:Envelope>').encode("utf-8")


# XML 1.0에서 쓸 수 없는 문자(탭, LF, CR 외의 C0 제어문자, 서로게이트, U+FFFE/FFFF).
_XML_INVALID = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _xml_text(value: str, what: str) -> str:
    """요소 내용으로 쓸 문자열을 이스케이프한다. CR은 파서가 LF로 바꾸므로 ``&#13;``로 보낸다.

    XML로 나타낼 수 없는 문자가 있으면 ValueError(값 자체는 메시지에 넣지 않는다).
    """
    if _XML_INVALID.search(value):
        raise ValueError(f"{what}에 XML로 보낼 수 없는 제어문자가 있습니다")
    return escape(value, {"\r": "&#13;"})


def _moref(tag: str, ref: tuple[str, str]) -> str:
    """ManagedObjectReference 요소. 서버가 준 값도 이스케이프해 요청 XML 구조를 못 바꾸게 한다."""
    return f"<{tag} type={quoteattr(ref[0])}>{_xml_text(ref[1], tag)}</{tag}>"


def _ref(el: ET.Element | None) -> tuple[str, str]:
    """응답의 moref 요소를 (type, value)로. 없거나 비면 ValueError."""
    if el is None or not el.get("type") or not el.text:
        raise ValueError("ManagedObjectReference가 없습니다")
    return el.get("type", ""), el.text


class SoapSession:
    """SOAP 세션 상태. 쿠키는 메모리에만 두고 repr에도 넣지 않는다."""

    def __init__(self, host: str, ctx: ssl.SSLContext, action: str) -> None:
        self.host = host
        self.ctx = ctx
        self.action = action
        self.cookie: str | None = None

    def __repr__(self) -> str:
        return f"SoapSession(host={self.host!r}, logged_in={self.cookie is not None})"

    def call(self, inner: str) -> tuple[ET.Element, Any]:
        """``/sdk``로 POST하고 (Body 첫 자식, 응답 헤더)를 반환한다.

        Body 첫 자식이 ``{urn:vim25}<요청 이름>Response``가 아니면 ValueError다. 다른 응답을
        빈 결과로 받아들여 목록 일부가 조용히 빠지지 않게 한다.
        """
        op = re.match(r"<(\w+) ", inner)
        if op is None:
            raise ValueError("SOAP 요청 이름을 알 수 없습니다")
        expected = _vim(op.group(1) + "Response")
        headers = {"Content-Type": "text/xml; charset=utf-8", "SOAPAction": self.action}
        if self.cookie:
            headers["Cookie"] = f"{_SOAP_COOKIE}={self.cookie}"
        req = request.Request(f"https://{self.host}/sdk", data=_envelope(inner),
                              method="POST", headers=headers)
        opener = request.build_opener(request.HTTPSHandler(context=self.ctx), _NoRedirect)
        try:
            with opener.open(req, timeout=DEFAULT_TIMEOUT) as resp:
                data = _read_capped(resp)
                resp_headers = getattr(resp, "headers", None)
        except error.HTTPError as e:
            # vim25는 Fault를 HTTP 500 본문으로 준다. Fault로 해석되지 않으면 원래 오류를 낸다.
            if e.code != 500 or e.fp is None:
                raise
            # 본문 읽기 중 타임아웃, 끊김(OSError, HTTPException)은 그대로 올려 보낸다.
            # 자동 감지가 전송 오류를 "SOAP 아님"으로 오인해 REST로 넘어가지 않게 하기 위해서다.
            fault_body = _read_capped(e)
            try:
                body = _soap_body(fault_body)
            except SoapFault:
                raise
            except ValueError:
                raise e from None
            raise ValueError(f"HTTP 500인데 Fault가 아닌 응답: {_local(body.tag)}") from None
        result = _soap_body(data)
        if result.tag != expected:
            raise ValueError(f"SOAP 응답 이름이 다릅니다: {_local(result.tag)}")
        return result, resp_headers


def retrieve_service_content(host: str, ctx: ssl.SSLContext) -> dict:
    """인증 없이 RetrieveServiceContent를 부른다. about 정보와 필요한 관리 객체 moref를 반환한다."""
    sess = SoapSession(host, ctx, "urn:vim25")
    resp, _ = sess.call('<RetrieveServiceContent xmlns="urn:vim25">'
                        '<_this type="ServiceInstance">ServiceInstance</_this>'
                        '</RetrieveServiceContent>')
    rv = resp.find(_vim("returnval"))
    if rv is None:
        raise ValueError("RetrieveServiceContent 응답 형식이 다릅니다")
    about = rv.find(_vim("about"))
    sc = {
        "apiType": _text(about, "apiType"),
        "apiVersion": _text(about, "apiVersion"),
        "fullName": _text(about, "fullName"),
    }
    for key in ("rootFolder", "propertyCollector", "viewManager", "sessionManager"):
        el = rv.find(_vim(key))
        sc[key] = _ref(el) if el is not None else None
    return sc


def _soap_action(sc: dict) -> str:
    version = sc.get("apiVersion", "")
    return f"urn:vim25/{version}" if _API_VERSION_RE.match(version) else "urn:vim25"


def soap_login(host: str, user: str, password: str, ctx: ssl.SSLContext,
               sc: dict) -> SoapSession:
    """SessionManager.Login. 성공하면 세션 쿠키를 가진 SoapSession을 반환한다.

    Raises:
        SoapFault: InvalidLogin 등.
        ValueError: 필요한 관리 객체가 없거나 세션 쿠키가 오지 않았을 때.
    """
    if not (sc.get("sessionManager") and sc.get("rootFolder") and sc.get("propertyCollector")
            and sc.get("viewManager")):
        raise ValueError("ServiceContent에 sessionManager/rootFolder/propertyCollector/"
                         "viewManager가 없습니다")
    sess = SoapSession(host, ctx, _soap_action(sc))
    _, headers = sess.call(
        '<Login xmlns="urn:vim25">' + _moref("_this", sc["sessionManager"])
        + f"<userName>{_xml_text(user, 'VCENTER_USER')}</userName>"
        + f"<password>{_xml_text(password, 'VCENTER_PASSWORD')}</password></Login>")
    cookie = None
    for raw in (headers.get_all("Set-Cookie") or []) if headers is not None else []:
        jar = http.cookies.SimpleCookie()
        try:
            jar.load(raw)
        except http.cookies.CookieError:
            continue
        if _SOAP_COOKIE in jar:
            cookie = jar[_SOAP_COOKIE].coded_value
    if not cookie or any(c in cookie for c in "\r\n;"):
        raise ValueError("로그인 응답에 세션 쿠키가 없습니다")
    sess.cookie = cookie
    return sess


def soap_logout(sess: SoapSession, sc: dict) -> None:
    """Logout. 실패해도 예외를 내지 않는다(세션은 서버 유휴 타임아웃으로도 만료된다)."""
    try:
        sess.call('<Logout xmlns="urn:vim25">' + _moref("_this", sc["sessionManager"])
                  + "</Logout>")
    except (OSError, http.client.HTTPException, ValueError, SoapFault):
        pass
    finally:
        sess.cookie = None


def _int_or_blank(value: str) -> Any:
    return int(value) if re.fullmatch(r"-?\d{1,12}", value or "") else ""


def _parse_retrieve_result(rv: ET.Element | None) -> tuple[list[tuple[str, dict]], str | None]:
    """RetrieveResult를 ([(moref 값, {속성 경로: 값})], 다음 token)으로."""
    if rv is None:   # RetrievePropertiesEx는 일치하는 객체가 없으면 null을 반환한다.
        return [], None
    out = []
    for obj in rv.findall(_vim("objects")):
        ref = obj.find(_vim("obj"))
        if ref is None or ref.get("type") != "VirtualMachine" or not ref.text:
            continue
        props = {}
        for prop in obj.findall(_vim("propSet")):
            props[_text(prop, "name")] = _text(prop, "val")
        out.append((ref.text, props))
    token = _text(rv, "token") or None
    return out, token


def _vm_property_filter(view: tuple[str, str]) -> str:
    paths = "".join(f"<pathSet>{escape(p)}</pathSet>" for p in _VM_PROPS)
    return ("<specSet>"
            f"<propSet><type>VirtualMachine</type><all>false</all>{paths}</propSet>"
            "<objectSet>" + _moref("obj", view) + "<skip>true</skip>"
            '<selectSet xsi:type="TraversalSpec"><name>traverseView</name>'
            "<type>ContainerView</type><path>view</path><skip>false</skip></selectSet>"
            "</objectSet></specSet>")


def soap_collect_vms(sess: SoapSession, sc: dict, details: bool,
                     tools: bool = False) -> list[dict]:
    """ContainerView + RetrievePropertiesEx로 전체 VM을 모아 REST 백엔드와 같은 레코드로 반환한다.

    SOAP은 필요한 속성을 한 번에 받으므로 ``details``, ``tools``는 어느 칸을 채울지만 정한다.
    """
    pc = sc["propertyCollector"]
    resp, _ = sess.call('<CreateContainerView xmlns="urn:vim25">'
                        + _moref("_this", sc["viewManager"])
                        + _moref("container", sc["rootFolder"])
                        + "<type>VirtualMachine</type><recursive>true</recursive>"
                        "</CreateContainerView>")
    view = _ref(resp.find(_vim("returnval")))
    try:
        resp, _ = sess.call('<RetrievePropertiesEx xmlns="urn:vim25">' + _moref("_this", pc)
                            + _vm_property_filter(view)
                            + f"<options><maxObjects>{_SOAP_PAGE_SIZE}</maxObjects></options>"
                            "</RetrievePropertiesEx>")
        found, token = _parse_retrieve_result(resp.find(_vim("returnval")))
        pages = 1
        while token:
            if pages >= _SOAP_MAX_PAGES:
                raise ValueError("RetrievePropertiesEx 페이지가 끝나지 않습니다")
            resp, _ = sess.call('<ContinueRetrievePropertiesEx xmlns="urn:vim25">'
                                + _moref("_this", pc) + f"<token>{_xml_text(token, 'token')}</token>"
                                "</ContinueRetrievePropertiesEx>")
            more, token = _parse_retrieve_result(resp.find(_vim("returnval")))
            found += more
            pages += 1
    finally:
        try:
            sess.call('<DestroyView xmlns="urn:vim25">' + _moref("_this", view) + "</DestroyView>")
        except (OSError, http.client.HTTPException, ValueError, SoapFault):
            pass   # 뷰는 세션이 끝나면 함께 사라진다.

    records = []
    for moref, p in found:
        raw_power = p.get("runtime.powerState", "")
        power_state = _POWER_MAP.get(raw_power, raw_power)
        rec = {
            "vm_id": moref,
            "name": p.get("name", ""),
            "power_state": power_state,
            "cpu": _int_or_blank(p.get("config.hardware.numCPU", "")),
            "memory_mib": _int_or_blank(p.get("config.hardware.memoryMB", "")),
            "ip_address": "",
            "guest_hostname": "",
            "health": assess_health(power_state),
            "tools_run_state": "",
            "tools_version_status": "",
            "tools_health": "",
        }
        if tools:
            if power_state == "POWERED_ON":
                run = p.get("guest.toolsRunningStatus", "")
                ver = p.get("guest.toolsVersionStatus2", "")
                rec["tools_run_state"] = _TOOLS_RUN_MAP.get(run, run)
                rec["tools_version_status"] = _TOOLS_VERSION_MAP.get(ver, ver)
            rec["tools_health"] = assess_tools(
                power_state, rec["tools_run_state"], rec["tools_version_status"])
        if details:
            rec["ip_address"] = p.get("guest.ipAddress", "")
            rec["guest_hostname"] = p.get("guest.hostName", "")
        records.append(rec)
    return records


def count_by(records: list[dict], key: str = "health") -> dict[str, int]:
    """``key`` 값별 개수(키 정렬). 빈 값과 None은 세지 않는다."""
    counts: dict[str, int] = {}
    for r in records:
        value = r.get(key, "")
        if value == "" or value is None:
            continue
        value = str(value)
        counts[value] = counts.get(value, 0) + 1
    return dict(sorted(counts.items()))


def summarize(records: list[dict], key: str = "health") -> str:
    """``key`` 값별 개수 요약 문자열 (예: running=12  stopped=3). 빈 값은 세지 않는다."""
    return "  ".join(f"{k}={v}" for k, v in count_by(records, key).items())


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
    # VM 이름, IP는 서버(와 게스트 OS)가 정한 값이다. ESC 같은 제어문자가 그대로 나가면 터미널
    # 제어 시퀀스로 실행되므로 _printable을 거친다. 이름이 null이어도 정렬이 깨지지 않게 str로 비교한다.
    for r in sorted(records, key=lambda x: (str(x.get("vcenter", "")), str(x.get("health", "")),
                                            str(x.get("name", "")))):
        print("  ".join(f"{_printable(_blank(r.get(c)), w):<{w}}" for c, w in cols))
    print(f"\n총 {len(records)}대  |  " + summarize(records))
    if by_vcenter:
        print("vCenter  |  " + summarize(records, "vcenter"))
    if with_tools:
        print("Tools  |  " + summarize(records, "tools_health"))


def _blank(value: Any) -> Any:
    """JSON null(None)을 빈 칸으로. 표와 CSV에 ``None``이 찍히지 않게 한다."""
    return "" if value is None else value


def csv_safe(value: Any) -> Any:
    """스프레드시트가 수식으로 실행하지 않도록 문자열 셀 앞에 작은따옴표를 붙인다.

    VM 이름은 vCenter 사용자가, 게스트 호스트명은 게스트 OS가 정하는 값이라 믿을 수 없다.
    ``=HYPERLINK(...)`` 같은 값이 그대로 들어가면 CSV를 연 사람의 엑셀에서 실행된다.
    앞쪽 공백 뒤에 오는 수식 문자도 막는다. 문자열이 아닌 값(cpu 개수 등)은 그대로 둔다.
    """
    if isinstance(value, str) and value.lstrip(" ").startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


@contextmanager
def _atomic_text(path: str, encoding: str = "utf-8") -> Iterator[TextIO]:
    """같은 디렉터리의 임시 파일에 쓰고 끝나면 ``path``로 바꿔 넣는다.

    중간에 실패하면 임시 파일을 지우고 기존 파일은 그대로 둔다(cron이 읽는 CSV가 반쯤 쓰인
    채로 남지 않는다). 임시 파일은 ``mkstemp``가 만들어 POSIX에서 권한이 0600이다.
    인벤토리에는 내부 IP와 호스트명이 들어 있어 같은 서버의 다른 계정이 읽지 못하게 한다.
    ``path``가 심볼릭 링크면 링크를 따라가 쓰지 않고 링크 자리를 새 파일로 바꾼다.
    """
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".vmpulse-", suffix=".tmp", dir=directory)
    try:
        # 짝 없는 서로게이트(JSON의 "\ud800" 등)는 UTF-8로 못 쓴다. 파일이 반쯤 쓰이다 멈추지 않게
        # 역슬래시 표기 그대로 남긴다.
        with os.fdopen(fd, "w", newline="", encoding=encoding, errors="backslashreplace") as f:
            yield f
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_csv(records: list[dict], path: str) -> None:
    """엑셀에서 한글이 안 깨지도록 utf-8-sig로 저장한다. 문자열 셀은 ``csv_safe``를 거친다.

    열은 모든 레코드의 키를 처음 나온 순서대로 합친 것이다(레코드마다 키가 달라도 실패하지 않는다).
    """
    if not records:
        return
    fields = list(dict.fromkeys(k for r in records for k in r))
    with _atomic_text(path, "utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=fields, restval="")
        writer.writeheader()
        writer.writerows({k: csv_safe(_blank(v)) for k, v in r.items()} for r in records)


# 지난 CSV와 비교하는 칸. tools_health는 --tools 없이 돈 쪽이 빈칸이므로 양쪽 다 값이 있을 때만 본다.
_DIFF_FIELDS = ("name", "power_state", "health", "cpu", "memory_mib", "tools_health")
_DIFF_OPTIONAL = frozenset({"tools_health"})


def _csv_cell(value: Any) -> str:
    """``write_csv``가 이 값을 쓸 때의 문자열. 지난 CSV 값과 같은 표현으로 비교하려고 쓴다
    (수식 이스케이프된 이름도 양쪽이 같은 모양이 된다)."""
    v = csv_safe(_blank(value))
    return v if isinstance(v, str) else str(v)


def read_previous_csv(path: str) -> tuple[list[dict], bool]:
    """이 도구가 쓴 CSV를 읽어 (행 목록, vcenter 열 유무)를 반환한다. vm_id 열이 없으면 ValueError."""
    # csv 모듈의 칸 하나 기본 한도(128 KiB)보다 긴 값도 write_csv는 쓴다. 자기가 쓴 파일을
    # 다시 못 읽지 않게 응답 한도만큼 올렸다가 되돌린다.
    old_limit = csv.field_size_limit(MAX_JSON_RESPONSE)
    try:
        with open(path, encoding="utf-8-sig", newline="") as f:
            reader = csv.DictReader(f)
            fields = reader.fieldnames or []
            if "vm_id" not in fields:
                raise ValueError("vm_id 열이 없습니다(이 도구가 쓴 CSV가 아닙니다)")
            rows = list(reader)
    finally:
        csv.field_size_limit(old_limit)
    return rows, "vcenter" in fields


def diff_inventory(prev_rows: list[dict], prev_has_vcenter: bool, records: list[dict],
                   report_removed: bool = True, several_targets: bool = False) -> dict:
    """지난 CSV 행과 이번 레코드를 (vcenter, vm_id)로 맞춰 추가, 삭제, 변경을 낸다.

    vcenter 열이 한쪽에만 있으면(예전 판의 CSV) vm_id만으로 맞춘다. vm_id가 빈 행은 맞출 키가
    없어 비교하지 않는다. ``report_removed=False``면 삭제 판정을 생략한다. 일부 대상이 실패한
    실행에서는 그 대상의 VM이 전부 "삭제"로 보이기 때문이다.
    """
    use_vc = prev_has_vcenter and all("vcenter" in r for r in records)

    def key(vc: str, vm_id: str) -> tuple[str, str]:
        return (vc if use_vc else "", vm_id)

    # 대상이 여러 대면 이번에 VM이 한 대에서만 모였어도(나머지 실패, 0대) 지난 CSV에는 다른
    # 대상의 같은 vm_id가 섞여 있을 수 있다.
    if not use_vc and (several_targets or len({_csv_cell(r.get("vcenter")) for r in records}) > 1):
        # vm-1042 는 vCenter마다 따로 있다. vm_id만으로 맞추면 서로 덮어써 변경을 놓친다.
        raise ValueError("vcenter 열이 없는 CSV와는 여러 대에서 모은 결과를 비교할 수 없습니다")
    prev = {key(r.get("vcenter") or "", r.get("vm_id") or ""): r
            for r in prev_rows if r.get("vm_id")}
    cur = {key(_csv_cell(r.get("vcenter")), _csv_cell(r.get("vm_id"))): r
           for r in records if _csv_cell(r.get("vm_id"))}
    added, removed, changed = [], [], []
    for k in sorted(cur.keys() - prev.keys()):
        added.append({"vcenter": k[0], "vm_id": k[1], "name": _csv_cell(cur[k].get("name"))})
    if report_removed:
        for k in sorted(prev.keys() - cur.keys()):
            removed.append({"vcenter": k[0], "vm_id": k[1], "name": prev[k].get("name") or ""})
    for k in sorted(cur.keys() & prev.keys()):
        for field in _DIFF_FIELDS:
            before = prev[k].get(field) or ""
            after = _csv_cell(cur[k].get(field))
            if field in _DIFF_OPTIONAL and not (before and after):
                continue
            if before != after:
                changed.append({"vcenter": k[0], "vm_id": k[1],
                                "name": _csv_cell(cur[k].get("name")),
                                "field": field, "before": before, "after": after})
    return {"added": added, "removed": removed, "changed": changed,
            "removed_skipped": not report_removed}


def print_diff(diff: dict, prev_path: str) -> None:
    """``diff_inventory`` 결과를 한 줄씩 출력한다. 서버 값은 ``_printable``을 거친다."""
    def label(e: dict) -> str:
        vc = f"[{_printable(e['vcenter'], 60)}] " if e["vcenter"] else ""
        return f"{vc}{_printable(e['vm_id'], 40)}  {_printable(e['name'], 60)}"

    changed_vms = len({(e["vcenter"], e["vm_id"]) for e in diff["changed"]})
    print(f"\n지난 CSV 대비 ({_printable(prev_path)})  |  추가 {len(diff['added'])}대  "
          f"삭제 {len(diff['removed'])}대  변경 {changed_vms}대({len(diff['changed'])}항목)")
    for e in diff["added"]:
        print(f"+ {label(e)}")
    for e in diff["removed"]:
        print(f"- {label(e)}")
    for e in diff["changed"]:
        print(f"~ {label(e)}  {e['field']}: {_printable(e['before'], 60)} -> "
              f"{_printable(e['after'], 60)}")
    if diff["removed_skipped"]:
        print("(실패한 대상이 있어 삭제 판정은 생략했습니다)")


JSON_SCHEMA_VERSION = 1


def build_report(records: list[dict], targets: list[dict], diff: dict | None = None) -> dict:
    """``--json`` 출력 문서. 자격증명은 넣지 않는다(대상은 설정 파일 경로와 호스트만).

    targets: ``{"env", "host", "ok", "vms", "error"}`` 목록. 실패한 대상은 ``ok=false``와 오류 문구.
    """
    return {
        "tool": "vmpulse",
        "schema_version": JSON_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "targets": targets,
        "summary": {
            "total": len(records),
            "health": count_by(records, "health"),
            "tools_health": count_by(records, "tools_health"),
            "issues": len(find_issues(records)),
        },
        "vms": records,
        **({"diff": diff} if diff is not None else {}),
    }


def dump_json(report: dict) -> str:
    """ASCII만 쓰는 JSON 문자열. 제어문자, 짝 없는 서로게이트, 비 ASCII는 ``\\uXXXX``로 나가므로
    콘솔 인코딩(cp949 등)에서 깨지거나 터미널 제어 시퀀스로 실행되지 않는다."""
    return json.dumps(report, ensure_ascii=True, indent=2, default=str)


def write_json(report: dict, path: str) -> None:
    with _atomic_text(path) as f:
        f.write(dump_json(report) + "\n")


class Config(NamedTuple):
    """접속 설정 한 벌. 앞 다섯 칸은 예전 튜플과 같은 순서다."""
    host: str
    user: str
    password: str
    insecure: bool
    cafile: str | None
    api: str = "auto"
    cert_sha256: str | None = None

    def __repr__(self) -> str:
        # NamedTuple 기본 repr은 비밀번호를 그대로 보여준다(예외, 디버그 출력으로 샐 수 있다).
        return (f"Config(host={self.host!r}, user={self.user!r}, password='***', "
                f"insecure={self.insecure!r}, cafile={self.cafile!r}, api={self.api!r}, "
                f"cert_sha256={self.cert_sha256!r})")


_API_CHOICES = ("auto", "rest", "soap")


def _config_getter(path: str, file_only: bool) -> Any:
    """설정 값을 꺼낼 함수를 반환한다. file_only면 그 파일만, 아니면 .env + 환경변수."""
    if file_only:
        if not os.path.isfile(path):
            sys.exit(f"설정 파일이 없습니다: {path}")
        return read_env(path).get
    load_env(path)
    return os.getenv


def _check_host(host: str | None, path: str) -> str:
    if not host:
        sys.exit(f"VCENTER_HOST를 {path}에 설정하세요.")
    if not _HOST_RE.match(host):
        sys.exit("VCENTER_HOST는 호스트명 또는 IP(선택 :포트)만 적습니다. "
                 "https://, 경로, 계정@ 은 넣지 마세요.")
    return host


def _check_pin(raw: str | None) -> str | None:
    if not raw:
        return None
    pin = normalize_fingerprint(raw)
    if pin is None:
        sys.exit("VCENTER_CERT_SHA256은 SHA-256 지문(hex 64자, 콜론 허용)이어야 합니다. "
                 "--show-cert로 확인할 수 있습니다.")
    return pin


def load_config(path: str = ".env", file_only: bool = False) -> Config:
    """.env에서 접속 정보를 로드한다 (누락 시 명확한 에러).

    Args:
        path: 읽을 .env 파일.
        file_only: True면 그 파일의 값만 쓴다. vCenter 여러 대를 돌릴 때 켠다.
            환경변수를 섞으면 첫 파일 값이나 셸의 값이 다른 vCenter에 새어 들어간다.

    Returns:
        ``Config`` (앞 다섯 칸은 ``(host, user, password, insecure, cafile)``).

    Raises:
        SystemExit: VCENTER_HOST/VCENTER_USER/VCENTER_PASSWORD 중 하나라도
            비어 있거나, VCENTER_HOST, VCENTER_API, VCENTER_CERT_SHA256 형식이 잘못됐으면
            안내 메시지와 함께 종료한다.
    """
    get = _config_getter(path, file_only)
    host = get("VCENTER_HOST")
    user = get("VCENTER_USER")
    password = get("VCENTER_PASSWORD")
    # and 체인으로 검사해야 이후 코드에서 None이 아닌 str로 타입이 좁혀진다(정적 검사 통과).
    if not (host and user and password):
        sys.exit(f"VCENTER_HOST / VCENTER_USER / VCENTER_PASSWORD를 {path}에 설정하세요. "
                 "(.env.example을 복사해 만든 뒤 값을 채우면 됩니다.)")
    _check_host(host, path)
    # 기본은 검증한다. 끄려면 VCENTER_INSECURE=true 를 명시해야 한다.
    insecure = (get("VCENTER_INSECURE") or "false").strip().lower() in ("1", "true", "yes")
    pin = _check_pin(get("VCENTER_CERT_SHA256"))
    cafile = get("VCENTER_CA_FILE") or None
    if cafile and not pin and not os.path.isfile(cafile):
        sys.exit(f"VCENTER_CA_FILE 파일이 없습니다: {cafile}")
    api = (get("VCENTER_API") or "auto").strip().lower()
    if api not in _API_CHOICES:
        sys.exit("VCENTER_API는 auto, rest, soap 중 하나입니다.")
    return Config(host, user, password, insecure, cafile, api, pin)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="vCenter, ESXi VM 인벤토리 수집 (읽기 전용, 의존성 0)")
    parser.add_argument("--details", action="store_true",
                        help="게스트 IP/호스트명까지 조회 (VMware Tools 필요, 느림)")
    parser.add_argument("--tools", action="store_true",
                        help="켜진 VM의 VMware Tools 실행, 버전 상태를 조회해 판정 (VM당 요청 1건)")
    parser.add_argument("--csv", metavar="PATH", help="결과를 CSV로도 저장")
    parser.add_argument("--json", metavar="PATH",
                        help="결과를 JSON으로 저장(대상별 성공 여부, 요약, VM 목록). "
                             "'-' 면 표 대신 표준 출력으로 낸다")
    parser.add_argument("--diff", metavar="PREV_CSV",
                        help="지난번 --csv 결과와 비교해 추가, 삭제, 변경된 VM을 출력한다. "
                             "파일이 없으면 비교만 건너뛴다(--csv 와 같은 경로를 줘도 된다)")
    parser.add_argument("--fail-on-issues", action="store_true",
                        help="문제 VM(전원 상태 unknown, Tools 판정이 OK/N/A 아님)이 있으면 종료 코드 3. "
                             "cron, 모니터링용. Tools 판정은 --tools 가 있어야 한다")
    parser.add_argument("--env", metavar="PATH", action="append",
                        help="접속 정보 파일. vCenter가 여러 대면 대마다 파일을 만들어 여러 번 준다 "
                             "(예: --env vc1.env --env vc2.env). 없으면 .env 하나")
    parser.add_argument("--show-cert", nargs="?", const="", metavar="HOST",
                        help="서버 인증서(주체, 발급자, SAN, 만료, SHA-256 지문)만 출력하고 종료한다. "
                             "로그인하지 않는다. HOST를 생략하면 --env 파일의 VCENTER_HOST")
    args = parser.parse_args()

    env_files = args.env or [".env"]
    multi = len(env_files) > 1
    if args.show_cert is not None:
        _show_certs(args.show_cert, env_files, multi)
        return
    if args.csv and args.json and args.json != "-" and _same_path(args.csv, args.json):
        parser.error("--csv 와 --json 은 다른 파일이어야 합니다")
    if args.diff and args.json and args.json != "-" and _same_path(args.diff, args.json):
        parser.error("--json 이 --diff 기준 CSV를 덮어쓰게 됩니다. 다른 파일을 주세요")
    if args.fail_on_issues and not args.tools:
        print("안내: --tools 없이 --fail-on-issues 를 쓰면 전원 상태(unknown)만 봅니다.",
              file=sys.stderr)

    # 지난 CSV는 접속 전에 읽는다. --csv 와 같은 경로여도 덮어쓰기 전 내용과 비교하고,
    # 깨진 파일이면 vCenter에 붙기 전에 멈춘다.
    previous = _load_previous(args.diff) if args.diff else None

    records: list[dict] = []
    failed: list[str] = []
    targets: list[dict] = []
    for path in env_files:
        host = None
        try:
            cfg = Config(*load_config(path, file_only=multi))
            host = cfg.host
            got = _collect_one(cfg.host, cfg.user, cfg.password, cfg.insecure, cfg.cafile, args,
                               api=cfg.api, pin=cfg.cert_sha256)
        except SystemExit as e:
            if not multi:
                raise
            # 한 대가 안 돼도 나머지는 돌린다. 실패는 끝에 모아 알리고 종료 코드 1로 끝낸다.
            failed.append(f"{_printable(path)}: {e.code}")
            targets.append({"env": path, "host": host, "ok": False, "vms": 0, "error": str(e.code)})
            print(f"[실패] {_printable(path)}: {e.code}", file=sys.stderr)
            continue
        targets.append({"env": path, "host": cfg.host, "ok": True, "vms": len(got), "error": None})
        records += [{"vcenter": cfg.host, **r} for r in got]

    diff = None
    if previous is not None:
        try:
            diff = diff_inventory(*previous, records, report_removed=not failed,
                                  several_targets=multi)
        except ValueError as e:
            print(f"--diff 생략: {e}", file=sys.stderr)
    json_stdout = args.json == "-"
    if not json_stdout:
        print_table(records, by_vcenter=multi)
        if diff is not None:
            print_diff(diff, args.diff)
    if args.csv:
        if failed and args.diff and _same_path(args.csv, args.diff):
            # 실패한 대상의 VM이 빠진 결과로 기준 파일을 바꾸면 다음 비교에서 그 VM이 전부
            # "추가"로 보이고, 장애 동안의 실제 삭제는 놓친다. 기준 파일은 그대로 둔다.
            print(f"\nCSV 미저장: 실패한 대상이 있어 --diff 기준 파일 "
                  f"{_printable(args.csv)} 을 덮어쓰지 않습니다.", file=sys.stderr)
        elif records:
            write_csv(records, args.csv)
            print(f"\nCSV 저장: {_printable(args.csv)}", file=sys.stderr)
        else:
            print("\nCSV 미저장: 수집된 VM이 없습니다.", file=sys.stderr)
    if args.json:
        report = build_report(records, targets, diff)
        if json_stdout:
            print(dump_json(report))
        else:
            write_json(report, args.json)
            print(f"JSON 저장: {_printable(args.json)}", file=sys.stderr)
    if failed:
        sys.exit(f"vCenter {len(env_files)}대 중 {len(failed)}대 실패: " + " / ".join(failed))
    issues = find_issues(records)
    if args.fail_on_issues and issues:
        print(f"문제 VM {len(issues)}대 (--fail-on-issues, 종료 코드 {EXIT_ISSUES})", file=sys.stderr)
        sys.exit(EXIT_ISSUES)


def _same_path(a: str, b: str) -> bool:
    """두 경로가 같은 파일을 가리키는가. 아직 없는 파일도 절대 경로로 비교한다."""
    try:
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
    except OSError:
        pass
    # realpath: 아직 없는 파일이어도 상위 디렉터리의 심볼릭 링크는 풀어서 비교한다.
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def _load_previous(path: str) -> tuple[list[dict], bool] | None:
    """--diff 파일을 읽는다. 없으면 안내 후 None(첫 실행), 읽을 수 없으면 종료."""
    if not os.path.exists(path):
        print(f"--diff: {_printable(path)} 가 없어 비교를 건너뜁니다(첫 실행).", file=sys.stderr)
        return None
    try:
        return read_previous_csv(path)
    except (OSError, ValueError, csv.Error) as e:
        sys.exit(f"--diff 파일을 읽지 못했습니다 ({_printable(path)}): {_printable(e)}")


def _show_certs(host_arg: str, env_files: list[str], multi: bool) -> None:
    """--show-cert. 계정, 비밀번호는 읽지도 요구하지도 않는다."""
    if host_arg:
        targets = [(_check_host(host_arg, "--show-cert"), None)]
    else:
        targets = []
        for path in env_files:
            get = _config_getter(path, multi)
            targets.append((_check_host(get("VCENTER_HOST"), path),
                            _check_pin(get("VCENTER_CERT_SHA256"))))
    for i, (host, pin) in enumerate(targets):
        if i:
            print()
        try:
            print(show_cert(host, pin))
        except (OSError, ValueError) as e:
            sys.exit(f"인증서를 가져오지 못했습니다 ({host}): {type(e).__name__}: {e}")


def _resolve_backend(host: str, ctx: ssl.SSLContext, api: str) -> tuple[str, dict | None]:
    """("rest" | "soap", ServiceContent 또는 None)을 정한다.

    auto면 인증 없는 RetrieveServiceContent의 about.apiType을 본다. HostAgent(단독 ESXi)면
    SOAP, VirtualCenter면 REST. /sdk가 막혀 있거나 SOAP이 아닌 응답이면 REST로 넘어간다.
    접속, TLS, 인증서 지문 오류는 넘어가지 않고 그대로 실패한다.
    """
    if api == "rest":
        return "rest", None
    try:
        sc = retrieve_service_content(host, ctx)
    except (error.HTTPError, ValueError, SoapFault) as e:
        if api == "soap":
            raise
        print(f"API 자동 감지 실패({type(e).__name__}), REST로 진행합니다.", file=sys.stderr)
        return "rest", None
    api_type = sc.get("apiType", "")
    shown = re.sub(r"[^\x20-\x7e]", "?", f"{api_type} ({sc.get('fullName', '')})")[:120]
    if api == "soap" or api_type == "HostAgent":
        print(f"API: {shown} -> SOAP(vim25)", file=sys.stderr)
        return "soap", sc
    print(f"API: {shown} -> REST", file=sys.stderr)
    return "rest", None


def _collect_rest(host: str, user: str, password: str, ctx: ssl.SSLContext,
                  args: argparse.Namespace) -> list[dict]:
    token = None
    try:
        token = login(host, user, password, ctx)
        return collect_vms(host, token, ctx, args.details, args.tools)
    finally:
        if token:
            logout(host, token, ctx)


def _collect_soap(host: str, user: str, password: str, ctx: ssl.SSLContext, sc: dict,
                  args: argparse.Namespace) -> list[dict]:
    sess = None
    try:
        sess = soap_login(host, user, password, ctx, sc)
        return soap_collect_vms(sess, sc, args.details, args.tools)
    finally:
        if sess is not None:
            soap_logout(sess, sc)


def _collect_one(host: str, user: str, password: str, insecure: bool, cafile: str | None,
                 args: argparse.Namespace, api: str = "auto",
                 pin: str | None = None) -> list[dict]:
    """vCenter 또는 ESXi 한 대에 로그인해 VM 목록을 모으고 세션을 닫는다. 실패하면 SystemExit.

    오류 문구에는 서버가 보낸 문자열(상태 줄, Fault 메시지)이 들어간다. 서버가 받은 비밀번호를
    그대로 되돌려 보내도 터미널, 로그, JSON에 남지 않게 실패 문구에서 비밀번호를 가린다.
    """
    try:
        return _collect_one_unredacted(host, user, password, insecure, cafile, args, api, pin)
    except SystemExit as e:
        if password and isinstance(e.code, str):
            # 문구는 _printable을 거쳤다. 비밀번호에 제어문자가 있으면 그 모양으로도 찾는다.
            masked = e.code
            for form in {password, _printable(password, len(password))}:
                masked = masked.replace(form, "***")
            if masked != e.code:
                raise SystemExit(masked) from None
        raise


def _collect_one_unredacted(host: str, user: str, password: str, insecure: bool,
                            cafile: str | None, args: argparse.Namespace, api: str,
                            pin: str | None) -> list[dict]:
    if pin:
        if insecure or cafile:
            print("안내: VCENTER_CERT_SHA256이 있으므로 VCENTER_INSECURE, VCENTER_CA_FILE 대신 "
                  "인증서 지문으로 검증합니다.", file=sys.stderr)
    elif insecure:
        print("경고: VCENTER_INSECURE=true 이므로 TLS 인증서 검증을 끕니다. 중간자가 계정과 세션 "
              "토큰을 가로챌 수 있습니다. VCENTER_CA_FILE이나 VCENTER_CERT_SHA256을 쓰세요.",
              file=sys.stderr)
    print(f"접속 중: {host} ...", file=sys.stderr)
    try:
        ctx = _ssl_context(insecure, cafile, pin)
        backend, sc = _resolve_backend(host, ctx, api)
        if backend == "soap" and sc is not None:
            records = _collect_soap(host, user, password, ctx, sc, args)
        else:
            records = _collect_rest(host, user, password, ctx, args)
    except SoapFault as e:
        if e.fault_type == "InvalidLogin":
            sys.exit("인증 실패: 계정과 비밀번호를 확인하세요 (SOAP InvalidLogin)")
        sys.exit(f"SOAP 오류 {_printable(e.fault_type, 80)}: {_printable(e.message)}")
    except error.HTTPError as e:
        hint = ("인증 실패: 계정과 비밀번호 확인" if e.code == 401
                else "URL/권한/스키마(/api vs /rest) 확인. 단독 ESXi면 VCENTER_API=soap")
        # reason은 서버가 보낸 상태 줄이다. 제어문자를 지운 뒤 출력한다.
        sys.exit(f"API 오류 {e.code}: {_printable(e.reason, 120)} ({hint})")
    except error.URLError as e:
        sys.exit(f"접속 실패: {_printable(e.reason)} (VCENTER_HOST/네트워크/인증서 확인)")
    except (OSError, http.client.HTTPException) as e:
        # 응답 읽기 중 타임아웃, 연결 끊김 등은 URLError로 감싸지지 않고 그대로 올라온다.
        sys.exit(f"통신 오류: {type(e).__name__}: {_printable(e)} (네트워크/타임아웃 확인)")
    except ValueError as e:
        # JSONDecodeError, UnicodeDecodeError, XML 파싱 실패, 응답 형태 불일치 모두 ValueError 하위다.
        sys.exit(f"응답을 해석하지 못했습니다: {_printable(e)}. vCenter, ESXi가 아닌 "
                 "프록시/로그인 페이지 응답일 수 있습니다 (VCENTER_HOST 확인).")
    return records


if __name__ == "__main__":
    main()
