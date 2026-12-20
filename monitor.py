#!/usr/bin/env python3
"""x402 public reliability monitor.

A small, standard-library-only (Python 3.11+; tested on CPython 3.12 here,
target Python 3.13) monitor
that probes a FIXED, curated list of public x402 v2 endpoints with UNPAID HTTP
requests and writes a static site plus JSON snapshots.

The check logic (14 checks, grades A/B/C/F, SSRF guard, first accept option
only, Permit2 exemption, GET-then-POST fallback) is adapted from DocSmith's
x402-check backend (venture/ops/x402check/check_server.py). The difference is
the transport: urllib is used so HTTP_PROXY / HTTPS_PROXY / NO_PROXY and the
platform proxy settings are honoured out of the box.

It never signs, never pays, never sends credentials, and never claims that a
service delivers after payment. Results are observations at a timestamp.

Usage:
  python3 monitor.py run --endpoints endpoints.json --out site/ [--timeout 10] [--dry-run]

Environment:
  X402MONITOR_ALLOW_LOCAL=1   TEST ONLY. Allow loopback/private targets (so the
                              offline tests can use a local mock server) and
                              bypass environment proxies for that local test.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import html
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit


MONITOR_VERSION = "1.0"
UPSTREAM_TIMEOUT = 10.0
MAX_REDIRECTS = 3
MAX_BODY_BYTES = 65536
MAX_URL_LENGTH = 2048
USER_AGENT = "x402-reliability-monitor/1.0 (+https://github.com/oleenwang)"

ALLOW_LOCAL_ENV = "X402MONITOR_ALLOW_LOCAL"
GRADES = ("A", "B", "C", "F")
HISTORY_FILE = "history.jsonl"

# Check ids in report order. The first 13 concern the paid endpoint itself;
# the 14th is the public discovery document.
CHECK_NAMES: tuple[tuple[str, str], ...] = (
    ("http_402", "Returns HTTP 402 for an unpaid request"),
    ("payment_required_header", "PAYMENT-REQUIRED header decodes to JSON"),
    ("x402_version", "x402Version is 2"),
    ("resource_object", "resource is an object with a url string"),
    ("accepts_array", "accepts is a non-empty array"),
    ("scheme_exact", "First payment option uses scheme exact"),
    ("network_caip2", "Network is a valid CAIP-2 ID"),
    ("asset_format", "Asset address is valid for the network"),
    ("payto_format", "payTo is present and valid for the network"),
    ("amount_atomic", "Amount is a positive integer string in atomic units"),
    ("extra_name", "EVM exact extra.name is present"),
    ("extra_version", "EVM exact extra.version is present"),
    ("response_body_json", "402 response body is a non-empty JSON object"),
    ("discovery_document", "/.well-known/x402 returns HTTP 200"),
)
CHECK_NAME_MAP = dict(CHECK_NAMES)
TOTAL_CHECKS = len(CHECK_NAMES)

_CAIP2_RE = re.compile(r"^[a-z0-9-]{3,8}:[A-Za-z0-9-]{1,32}$")
_EVM_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
_ATOMIC_RE = re.compile(r"^[1-9][0-9]*$")
_DECIMAL_RE = re.compile(r"^[0-9]+\.[0-9]+$")
_SSRF_TEST_MODE = False  # tests may set this only for direct unit checks


# ---------------------------------------------------------------------------
# URL validation and SSRF guard
# ---------------------------------------------------------------------------


class URLRejected(ValueError):
    """Base class for URLs the API should reject with HTTP 400."""


class URLFormatError(URLRejected):
    """Malformed URL or unsupported input."""


class URLBlockedError(URLRejected):
    """URL refused by the SSRF guard."""


class TargetUnreachableError(Exception):
    """DNS could not resolve a host to any address."""


class ChallengeError(ValueError):
    """The PAYMENT-REQUIRED header could not be decoded to a JSON object."""


class FetchError(Exception):
    def __init__(self, message: str, kind: str = "network") -> None:
        super().__init__(message)
        self.kind = kind


def allow_local_enabled() -> bool:
    return _SSRF_TEST_MODE or os.environ.get(ALLOW_LOCAL_ENV, "").strip() == "1"


_DENY_V4 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        # Cloud metadata / host-internal addresses that can look public.
        "168.63.129.16/32",   # Azure wireserver
        "169.254.169.254/32",  # AWS/GCP/Azure IMDS
        "169.254.170.2/32",    # ECS task metadata
        "192.0.0.192/32",      # Oracle metadata
        "100.100.100.200/32",  # Alibaba metadata
        "255.255.255.255/32",
    )
)

_DENY_V6 = tuple(
    ipaddress.ip_network(net)
    for net in (
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "100::/64",
        "2001::/32",
        "2001:db8::/32",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
        "fec0::/10",
        "ff00::/8",
        "fd00:ec2::254/128",  # AWS IMDSv2 IPv6 endpoint
    )
)


def _is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only for publicly routable unicast addresses."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        return False
    deny = _DENY_V4 if ip.version == 4 else _DENY_V6
    return not any(ip in network for network in deny)


@dataclass(frozen=True)
class ParsedURL:
    url: str
    scheme: str
    host: str
    port: int
    path: str
    query: str


def parse_target_url(raw: Any) -> ParsedURL:
    """Parse and normalise an http(s) URL. Does not perform DNS."""
    if not isinstance(raw, str):
        raise URLFormatError("url must be a string.")
    value = raw.strip()
    if not value:
        raise URLFormatError("url must not be empty.")
    if len(value) > MAX_URL_LENGTH:
        raise URLFormatError(f"url is too long (maximum {MAX_URL_LENGTH} characters).")
    if any(ch.isspace() or ord(ch) < 32 for ch in value):
        raise URLFormatError("url must not contain whitespace or control characters.")
    try:
        parts = urlsplit(value)
    except ValueError as exc:
        raise URLFormatError("url could not be parsed.") from exc
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise URLBlockedError("Only http:// and https:// URLs are allowed.")
    if parts.username is not None or parts.password is not None:
        raise URLBlockedError("URLs containing usernames or passwords are not allowed.")
    try:
        host = parts.hostname
        port = parts.port
    except ValueError as exc:
        raise URLFormatError("url contains an invalid port.") from exc
    if not host:
        raise URLFormatError("url must include a hostname.")
    if "%" in host:
        raise URLFormatError("url hostname contains an unsupported percent escape.")
    host = host.rstrip(".")
    if not host:
        raise URLFormatError("url must include a hostname.")
    try:
        ipaddress.ip_address(host)
        ascii_host = host
    except ValueError:
        try:
            ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise URLFormatError("url hostname is not valid.") from exc
        if not ascii_host:
            raise URLFormatError("url must include a hostname.")
    default_port = 443 if scheme == "https" else 80
    if port is None:
        port = default_port
    if not 1 <= port <= 65535:
        raise URLFormatError("url port must be between 1 and 65535.")
    host_part = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    netloc = host_part if port == default_port else f"{host_part}:{port}"
    path = parts.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parts.query, ""))
    return ParsedURL(normalized, scheme, ascii_host, port, path, parts.query)


# A getaddrinfo result reduced to (family, sockaddr). sockaddr already carries
# the chosen port and, for IPv6, flowinfo/scope id.
Address = tuple[int, tuple[Any, ...]]


def resolve_target(parsed: ParsedURL, allow_local: bool) -> list[Address]:
    """Resolve and validate every address for a host.

    If any resolved address is non-public, the whole URL is refused. Callers
    connect only to the returned socket addresses, which also closes the
    validate-then-reconnect DNS-rebinding window.
    """
    host = parsed.host
    port = parsed.port
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not allow_local and not _is_public_ip(literal):
            raise URLBlockedError(
                "That address is loopback, private, link-local, or reserved; only public internet targets are allowed."
            )
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        sockaddr: tuple[Any, ...]
        if literal.version == 6:
            sockaddr = (str(literal), port, 0, 0)
        else:
            sockaddr = (str(literal), port)
        return [(family, sockaddr)]

    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise TargetUnreachableError(f"DNS lookup failed for {host}.") from exc
    addresses: list[Address] = []
    seen: set[Address] = set()
    for family, _socktype, _proto, _canonname, sockaddr in infos:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_text = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            continue
        if not allow_local and not _is_public_ip(ip):
            raise URLBlockedError(
                "The hostname resolves to a non-public address; only public internet targets are allowed."
            )
        address: Address = (family, sockaddr)
        if address not in seen:
            addresses.append(address)
            seen.add(address)
    if not addresses:
        raise TargetUnreachableError(f"No usable address was found for {host}.")
    return addresses


# ---------------------------------------------------------------------------
# HTTP fetching: urllib transport (proxy-env aware) with validated redirects
# ---------------------------------------------------------------------------


_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Return control to fetch_chain so every redirect hop can be validated."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


def _build_opener(allow_local: bool) -> urllib.request.OpenerDirector:
    """Build a urllib opener.

    Production (allow_local=False): no explicit ProxyHandler is passed, so
    build_opener installs the default ProxyHandler, which reads HTTP_PROXY /
    HTTPS_PROXY / NO_PROXY (and platform proxy settings) exactly like
    urllib.request.urlopen does.

    Tests (allow_local=True): proxies are disabled so the loopback mock server
    is always reached directly.
    """

    if allow_local:
        return urllib.request.build_opener(
            _NoRedirectHandler(), urllib.request.ProxyHandler({})
        )
    return urllib.request.build_opener(_NoRedirectHandler())


@dataclass
class FetchResult:
    status: int
    headers: dict[str, str]
    body: bytes
    body_truncated: bool
    final_url: str
    redirects: int
    method: str


def _headers_to_map(headers: Any) -> dict[str, str]:
    header_map: dict[str, str] = {}
    items = headers.items() if hasattr(headers, "items") else headers
    for key, value in items:
        lower = str(key).lower()
        header_map[lower] = (
            f"{header_map[lower]}, {value}" if lower in header_map else str(value)
        )
    return header_map


def _describe_exception(exc: BaseException) -> tuple[str, str]:
    # urllib wraps transport failures in URLError(reason=...).
    if isinstance(exc, urllib.error.URLError) and not isinstance(exc, urllib.error.HTTPError):
        reason = exc.reason
        if isinstance(reason, BaseException):
            exc = reason
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "timed out while waiting for the target", "timeout"
    if isinstance(exc, socket.gaierror):
        return "DNS lookup failed", "dns"
    if isinstance(exc, ssl.SSLError):
        reason = getattr(exc, "reason", None) or str(exc)
        return f"TLS error: {str(reason).strip()[:160]}", "network"
    text = " ".join(str(exc).split())[:160]
    if text:
        return f"connection failed ({type(exc).__name__}: {text})", "network"
    return f"connection failed ({type(exc).__name__})", "network"


def fetch_chain(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    *,
    timeout: float = UPSTREAM_TIMEOUT,
    max_redirects: int = MAX_REDIRECTS,
    allow_local: bool | None = None,
) -> FetchResult:
    """Fetch one URL through urllib, following at most max_redirects hops.

    Every hop is re-validated by the SSRF guard before it is requested. The
    timeout is a total deadline for the entire redirect chain. Environment
    proxies are honoured in production. Only an unpaid request is ever sent.
    """

    if allow_local is None:
        allow_local = allow_local_enabled()
    opener = _build_opener(allow_local)
    deadline = time.monotonic() + timeout
    current = url
    current_method = method.upper()
    current_body = body
    current_headers = dict(headers or {})
    redirects = 0

    while True:
        try:
            parsed = parse_target_url(current)
        except URLRejected as exc:
            raise FetchError(f"URL rejected: {exc}", kind="blocked") from exc
        try:
            resolve_target(parsed, allow_local)
        except URLBlockedError as exc:
            raise FetchError(str(exc), kind="blocked") from exc
        except TargetUnreachableError as exc:
            raise FetchError(str(exc), kind="dns") from exc

        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            raise FetchError(f"timed out after {timeout:g}s", kind="timeout")
        request_headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/json, */*;q=0.5",
            "Connection": "close",
        }
        request_headers.update(current_headers)
        request = urllib.request.Request(
            parsed.url,
            data=current_body,
            headers=request_headers,
            method=current_method,
        )
        status: int | None = None
        response_headers: dict[str, str] = {}
        raw_body = b""
        try:
            try:
                response = opener.open(request, timeout=remaining)
            except urllib.error.HTTPError as exc:
                # Non-2xx (including 3xx, because redirects are disabled here)
                # is still a real HTTP response and must be graded, not raised.
                response = exc
            with response:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.code
                response_headers = _headers_to_map(response.headers)
                raw_body = response.read(MAX_BODY_BYTES + 1)
        except FetchError:
            raise
        except (
            urllib.error.URLError,
            OSError,
            http.client.HTTPException,
            UnicodeError,
            ValueError,
        ) as exc:
            message, kind = _describe_exception(exc)
            raise FetchError(message, kind=kind) from exc

        if status is None:  # pragma: no cover - defensive
            raise FetchError("no HTTP status was received", kind="network")
        body_truncated = len(raw_body) > MAX_BODY_BYTES
        payload = raw_body[:MAX_BODY_BYTES] if body_truncated else raw_body
        location = response_headers.get("location")
        if status in _REDIRECT_STATUSES and location:
            if redirects >= max_redirects:
                raise FetchError(
                    f"exceeded the redirect limit ({max_redirects}); last response was HTTP {status}",
                    kind="redirects",
                )
            next_url = urljoin(parsed.url, location.strip())
            redirects += 1
            if status == 303 or (status in (301, 302) and current_method == "POST"):
                current_method = "GET"
                current_body = None
                for header_name in ("Content-Type", "Content-Length"):
                    current_headers.pop(header_name, None)
            current = next_url
            continue
        return FetchResult(
            status=status,
            headers=response_headers,
            body=payload,
            body_truncated=body_truncated,
            final_url=parsed.url,
            redirects=redirects,
            method=current_method,
        )


# ---------------------------------------------------------------------------
# Challenge validation helpers
# ---------------------------------------------------------------------------


def decode_payment_required(header_value: str) -> dict[str, Any]:
    """Decode a PAYMENT-REQUIRED header into a JSON object.

    Accepts standard base64 (with optional padding) and base64url.
    """
    raw = header_value.strip()
    if not raw:
        raise ChallengeError("header is empty")
    padded = raw + "=" * (-len(raw) % 4)
    decoded: bytes | None = None
    try:
        decoded = base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        decoded = None
    if decoded is None and re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", raw):
        try:
            decoded = base64.urlsafe_b64decode(padded)
        except (binascii.Error, ValueError):
            decoded = None
    if decoded is None:
        raise ChallengeError("it is not valid base64")
    try:
        text = decoded.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ChallengeError("its base64 payload is not valid UTF-8") from exc
    try:
        payload = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ChallengeError("its base64 payload is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ChallengeError("its JSON payload is not an object")
    return payload


def _short(value: Any, limit: int = 80) -> str:
    if value is _MISSING:
        return "missing"
    try:
        text = json.dumps(value, ensure_ascii=False)
    except (TypeError, ValueError):
        text = repr(value)
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


_MISSING = object()


def _check(cid: str, status: str, detail: str, hint: str = "") -> dict[str, str]:
    return {
        "id": cid,
        "name": CHECK_NAME_MAP[cid],
        "status": status,
        "detail": detail,
        "hint": hint,
    }


def _skipped(cid: str, detail: str, hint: str = "") -> dict[str, str]:
    return _check(cid, "skip", detail, hint)


def _no_response_target_checks(detail: str) -> list[dict[str, str]]:
    checks = [_check("http_402", "fail", detail, "Make sure the URL is public, reachable, and returns HTTP 402 for unpaid requests.")]
    for cid, _name in CHECK_NAMES[1:13]:
        checks.append(
            _skipped(cid, "Not evaluated because no usable HTTP response was received.")
        )
    return checks


def _option_or_problem(
    payload: dict[str, Any] | None,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Return (option, skip_detail, fail_detail) for checks on accepts[0]."""
    if payload is None:
        return None, "Not evaluated because PAYMENT-REQUIRED did not decode to a JSON object.", None
    accepts = payload.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        return None, "Not evaluated because accepts is missing or empty.", None
    if not isinstance(accepts[0], dict):
        return None, None, "accepts[0] is not a JSON object."
    return accepts[0], None, None


def _target_checks(selected: FetchResult, http_note: str) -> list[dict[str, str]]:
    """Build the 13 checks that concern the paid endpoint response."""
    checks: list[dict[str, str]] = []
    status = selected.status

    # 1. HTTP status
    if status == 402:
        checks.append(_check("http_402", "pass", http_note))
    else:
        checks.append(
            _check(
                "http_402",
                "fail",
                http_note,
                "Return HTTP 402 Payment Required for unpaid requests, including a machine-readable challenge.",
            )
        )

    # 2. PAYMENT-REQUIRED header present + base64 JSON object
    raw_header = selected.headers.get("payment-required")
    payload: dict[str, Any] | None = None
    header_hint = (
        "Send the x402 v2 challenge as a base64-encoded JSON object in the "
        "PAYMENT-REQUIRED response header."
    )
    if raw_header is None:
        checks.append(
            _check(
                "payment_required_header",
                "fail",
                f"HTTP {status} response did not include a PAYMENT-REQUIRED header.",
                header_hint,
            )
        )
    elif not raw_header.strip():
        checks.append(
            _check(
                "payment_required_header",
                "fail",
                "PAYMENT-REQUIRED header is present but empty.",
                header_hint,
            )
        )
    else:
        try:
            payload = decode_payment_required(raw_header)
        except ChallengeError as exc:
            checks.append(
                _check(
                    "payment_required_header",
                    "fail",
                    f"PAYMENT-REQUIRED header is present, but {exc}.",
                    header_hint,
                )
            )
        else:
            checks.append(
                _check(
                    "payment_required_header",
                    "pass",
                    f"Header is present and decodes to a JSON object ({len(raw_header.strip())} encoded characters).",
                )
            )

    payload_skip = "Not evaluated because PAYMENT-REQUIRED did not decode to a JSON object."

    # 3. x402Version
    if payload is None:
        checks.append(_skipped("x402_version", payload_skip))
    else:
        version = payload.get("x402Version", _MISSING)
        if type(version) is int and version == 2:
            checks.append(_check("x402_version", "pass", "x402Version is the integer 2."))
        else:
            checks.append(
                _check(
                    "x402_version",
                    "fail",
                    f"x402Version is {_short(version)}; expected the integer 2.",
                    "Set x402Version to 2 in the PAYMENT-REQUIRED payload.",
                )
            )

    # 4. resource object with a url string
    if payload is None:
        checks.append(_skipped("resource_object", payload_skip))
    else:
        resource = payload.get("resource", _MISSING)
        if (
            isinstance(resource, dict)
            and isinstance(resource.get("url"), str)
            and resource["url"].strip()
        ):
            checks.append(
                _check(
                    "resource_object",
                    "pass",
                    f"resource.url is {_short(resource['url'], 120)}.",
                )
            )
        else:
            if resource is _MISSING:
                reason = "resource is missing."
            elif not isinstance(resource, dict):
                reason = f"resource is {_short(resource)} rather than an object."
            elif not isinstance(resource.get("url"), str):
                reason = "resource is an object, but resource.url is missing or not a string."
            else:
                reason = "resource.url is an empty string."
            checks.append(
                _check(
                    "resource_object",
                    "fail",
                    reason,
                    'Use resource: {"url": "https://your-api.example/resource"} in the challenge, not a bare URL string.',
                )
            )

    # 5. accepts non-empty array
    if payload is None:
        checks.append(_skipped("accepts_array", payload_skip))
    else:
        accepts = payload.get("accepts", _MISSING)
        if isinstance(accepts, list) and len(accepts) > 0:
            checks.append(
                _check("accepts_array", "pass", f"accepts contains {len(accepts)} payment option(s).")
            )
        else:
            if isinstance(accepts, list):
                reason = "accepts is an empty array."
            elif accepts is _MISSING:
                reason = "accepts is missing."
            else:
                reason = f"accepts is {_short(accepts)} rather than an array."
            checks.append(
                _check(
                    "accepts_array",
                    "fail",
                    reason,
                    "Add at least one payment option object to accepts.",
                )
            )

    option, option_skip, option_problem = _option_or_problem(payload)
    option_skip_hint = ""

    def add_option_check(
        cid: str,
        pass_detail: str,
        fail_detail: str,
        hint: str,
        *,
        pass_status: str = "pass",
    ) -> None:
        if option is None:
            if option_skip is not None:
                checks.append(_skipped(cid, option_skip, option_skip_hint))
            else:
                checks.append(_check(cid, "fail", option_problem or "accepts[0] is not usable.", "Make accepts[0] a JSON object describing one payment option."))
        elif fail_detail:
            checks.append(_check(cid, "fail", fail_detail, hint))
        else:
            checks.append(_check(cid, pass_status, pass_detail))

    network_value = option.get("network") if option is not None else None
    network_str = network_value if isinstance(network_value, str) else ""
    valid_network = isinstance(network_value, str) and bool(_CAIP2_RE.fullmatch(network_value))
    is_evm_network = network_str.startswith("eip155:")
    is_solana_network = network_str.startswith("solana:")

    # 6. scheme exact
    if option is not None:
        scheme = option.get("scheme", _MISSING)
        if scheme == "exact":
            scheme_detail = ""
            scheme_fail = ""
        else:
            scheme_detail = f"accepts[0].scheme is {_short(scheme)}; expected \"exact\"."
            scheme_fail = scheme_detail
    else:
        scheme_detail = scheme_fail = ""
    # Compute details before calling helper (helper expects precomputed strings
    # and handles option None separately).
    if option is not None:
        option_checks: list[tuple[str, str, str, str]] = []
        option_checks.append(
            (
                "scheme_exact",
                'accepts[0].scheme is "exact".',
                scheme_fail,
                'Set accepts[0].scheme to "exact" for a standard exact-payment challenge.',
            )
        )
        # 7. network CAIP-2
        if valid_network:
            option_checks.append(
                (
                    "network_caip2",
                    f"Network is {network_value} (CAIP-2).",
                    "",
                    "",
                )
            )
        else:
            option_checks.append(
                (
                    "network_caip2",
                    "",
                    f"accepts[0].network is {_short(network_value)}; expected a CAIP-2 ID such as eip155:8453 or solana:<reference>.",
                    "Use a CAIP-2 network ID such as eip155:8453 (Base) or solana:<genesis-prefix>.",
                )
            )
        # 8. asset
        asset = option.get("asset", _MISSING)
        asset_is_str = isinstance(asset, str)
        asset_evm = asset_is_str and bool(_EVM_ADDRESS_RE.fullmatch(asset))
        asset_b58 = asset_is_str and bool(_BASE58_RE.fullmatch(asset))
        asset_hint = (
            "Set asset to the token contract address (0x + 40 hex characters on EVM) "
            "or a base58 Solana mint address."
        )
        if is_evm_network:
            if asset_evm:
                asset_detail, asset_fail = "Asset is a valid 0x-prefixed 40-hex EVM token address.", ""
            elif asset_b58:
                asset_detail = ""
                asset_fail = f"accepts[0].asset is base58, but network {network_str} is EVM and needs a 0x-prefixed 40-hex address."
            else:
                asset_detail, asset_fail = "", f"accepts[0].asset is {_short(asset)}; expected a 0x-prefixed 40-hex EVM address for {network_str}."
        elif is_solana_network:
            if asset_b58:
                asset_detail, asset_fail = "Asset matches a base58 Solana mint address format.", ""
            elif asset_evm:
                asset_detail = ""
                asset_fail = f"accepts[0].asset is a 0x EVM address, but network {network_str} is Solana and needs a base58 mint address."
            else:
                asset_detail, asset_fail = "", f"accepts[0].asset is {_short(asset)}; expected a base58 Solana mint address (32-44 characters)."
        else:
            if asset_evm or asset_b58:
                asset_detail, asset_fail = "Asset matches a recognized address format (0x EVM address or base58 mint).", ""
            else:
                asset_detail, asset_fail = "", f"accepts[0].asset is {_short(asset)}; expected a 0x-prefixed 40-hex address or a base58 mint-like address (32-44 characters)."
        option_checks.append(("asset_format", asset_detail, asset_fail, asset_hint if asset_fail else ""))

        # 9. payTo
        pay_to = option.get("payTo", _MISSING)
        pay_is_str = isinstance(pay_to, str)
        pay_evm = pay_is_str and bool(_EVM_ADDRESS_RE.fullmatch(pay_to))
        pay_b58 = pay_is_str and bool(_BASE58_RE.fullmatch(pay_to))
        pay_hint = (
            "Set payTo to the receiving wallet: 0x + 40 hex characters on EVM, "
            "or a base58 Solana address (32-44 characters)."
        )
        if is_evm_network:
            if pay_evm:
                pay_detail, pay_fail = "payTo is a valid 0x-prefixed 40-hex EVM address.", ""
            elif pay_b58:
                pay_detail, pay_fail = "", f"payTo is base58, but network {network_str} is EVM and needs a 0x-prefixed 40-hex address."
            else:
                pay_detail, pay_fail = "", f"payTo is {_short(pay_to)}; expected a 0x-prefixed 40-hex EVM address for {network_str}."
        elif is_solana_network:
            if pay_b58:
                pay_detail, pay_fail = "payTo matches a base58 Solana address format.", ""
            elif pay_evm:
                pay_detail, pay_fail = "", f"payTo is a 0x EVM address, but network {network_str} is Solana and needs a base58 address."
            else:
                pay_detail, pay_fail = "", f"payTo is {_short(pay_to)}; expected a base58 Solana address (32-44 characters)."
        else:
            if pay_evm or pay_b58:
                pay_detail, pay_fail = "payTo matches a recognized address format (0x EVM address or base58).", ""
            else:
                pay_detail, pay_fail = "", f"payTo is {_short(pay_to)}; expected a 0x-prefixed 40-hex address or a base58 address (32-44 characters)."
        option_checks.append(("payto_format", pay_detail, pay_fail, pay_hint if pay_fail else ""))

        # 10. amount in atomic units
        amount_fields: list[tuple[str, Any]] = []
        if "amount" in option:
            amount_fields.append(("amount", option["amount"]))
        if "maxAmountRequired" in option:
            amount_fields.append(("maxAmountRequired", option["maxAmountRequired"]))
        amount_hint = (
            'Use a positive integer string in atomic units, e.g. "20000" for 0.02 USDC '
            '(6 decimals) — never a decimal dollar amount like "0.02".'
        )
        if not amount_fields:
            amount_detail, amount_fail = "", "accepts[0] has neither amount nor maxAmountRequired."
        else:
            amount_detail = ""
            amount_fail = ""
            valid_values: list[str] = []
            for field_name, value in amount_fields:
                if not isinstance(value, str):
                    amount_fail = f"{field_name} is {_short(value)} ({type(value).__name__}); expected a positive integer string in atomic units."
                    break
                stripped = value.strip()
                if _DECIMAL_RE.fullmatch(stripped) or "." in stripped:
                    amount_fail = (
                        f'{field_name} is {_short(value)}, which looks like a decimal token/dollar amount. '
                        'It must be a positive integer string in atomic units (e.g. "20000" for 0.02 USDC at 6 decimals).'
                    )
                    break
                if stripped in ("0", "00", "000") or re.fullmatch(r"0+", stripped or ""):
                    amount_fail = f"{field_name} is {_short(value)}; the amount must be greater than zero."
                    break
                if not _ATOMIC_RE.fullmatch(stripped):
                    amount_fail = f"{field_name} is {_short(value)}; expected a positive integer string with no sign, spaces, or decimal point."
                    break
                valid_values.append(f"{field_name}={value}")
            if not amount_fail:
                amount_detail = f"{', '.join(valid_values)} — positive integer atomic-unit string(s)."
        option_checks.append(("amount_atomic", amount_detail, amount_fail, amount_hint if amount_fail else ""))

        # 11-12. EIP-712 extra fields for exact EVM payments
        extra_required = scheme_fail == "" and is_evm_network
        extra = option.get("extra", _MISSING)
        extra_hint = 'Include extra: {"name": "USD Coin", "version": "2"} so EVM clients can build the EIP-712 domain.'
        if not extra_required:
            reason = "Not required: extra name/version is only required for exact payments on EVM networks."
            option_checks.append(("extra_name", reason, "", ""))
            option_checks.append(("extra_version", reason, "", ""))
        elif isinstance(extra, dict) and extra.get("assetTransferMethod") == "permit2":
            # x402 exact EVM spec: for Permit2, extra.name/version are only required when the
            # token supports EIP-2612 for gasless approval. The Permit2 signature itself uses
            # Permit2's own EIP-712 domain (name "Permit2", no version), so entries such as
            # Binance-Peg USDC/USDT on BNB Chain correctly ship only {"assetTransferMethod":"permit2"}.
            reason = (
                'Not required for Permit2 (extra.assetTransferMethod == "permit2"): the signature uses '
                "Permit2's own EIP-712 domain (name \"Permit2\", no version). extra.name/version are only "
                "needed when the token supports EIP-2612 gasless approval."
            )
            option_checks.append(("extra_name", reason, "", ""))
            option_checks.append(("extra_version", reason, "", ""))
        else:
            if not isinstance(extra, dict):
                extra_name_detail = extra_version_detail = ""
                extra_name_fail = extra_version_fail = "extra is missing or not an object; exact EVM payments require extra.name and extra.version."
                option_checks.append(("extra_name", extra_name_detail, extra_name_fail, extra_hint))
                option_checks.append(("extra_version", extra_version_detail, extra_version_fail, extra_hint))
            else:
                name = extra.get("name", _MISSING)
                if isinstance(name, str) and name.strip():
                    option_checks.append(("extra_name", f"extra.name is {_short(name)}.", "", ""))
                else:
                    option_checks.append(
                        (
                            "extra_name",
                            "",
                            f"extra.name is {_short(name)}; expected a non-empty string.",
                            extra_hint,
                        )
                    )
                version = extra.get("version", _MISSING)
                if (isinstance(version, str) and version.strip()) or (type(version) is int):
                    option_checks.append(("extra_version", f"extra.version is {_short(version)}.", "", ""))
                else:
                    option_checks.append(
                        (
                            "extra_version",
                            "",
                            f"extra.version is {_short(version)}; expected a non-empty string such as \"2\".",
                            extra_hint,
                        )
                    )

        for cid, pass_detail, fail_detail, hint in option_checks:
            add_option_check(cid, pass_detail, fail_detail, hint)
    else:
        # accepts missing/empty or malformed: downstream option checks skip/fail.
        for cid, _name in CHECK_NAMES[5:12]:
            add_option_check(cid, "", "", "")

    # 13. Response body is a non-empty JSON object. This tool's own
    # interoperability check: a header-only body gets a clear hint.
    body_hint = (
        "Include the challenge as a JSON object in the 402 response body as well as "
        "in PAYMENT-REQUIRED; an empty body is harder for clients and people to inspect."
    )
    if selected.body_truncated:
        checks.append(
            _check(
                "response_body_json",
                "fail",
                f"Response body exceeded the {MAX_BODY_BYTES // 1024} KiB inspection limit and was not parsed.",
                "Return a compact JSON object as the 402 response body.",
            )
        )
    elif not selected.body.strip():
        checks.append(
            _check(
                "response_body_json",
                "fail",
                "402 response body is empty; only the header carried the challenge.",
                body_hint,
            )
        )
    else:
        try:
            body_obj = json.loads(selected.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            checks.append(
                _check(
                    "response_body_json",
                    "fail",
                    "Response body is not valid UTF-8 JSON.",
                    "Return a JSON object in the 402 response body describing the challenge.",
                )
            )
        else:
            if isinstance(body_obj, dict) and len(body_obj) > 0:
                checks.append(
                    _check(
                        "response_body_json",
                        "pass",
                        f"Response body is a non-empty JSON object ({len(selected.body)} bytes).",
                    )
                )
            elif isinstance(body_obj, dict):
                checks.append(
                    _check(
                        "response_body_json",
                        "fail",
                        "Response body is an empty JSON object {}.",
                        body_hint,
                    )
                )
            else:
                checks.append(
                    _check(
                        "response_body_json",
                        "fail",
                        f"Response body is valid JSON but a {type(body_obj).__name__}, not an object.",
                        "Return a JSON object in the 402 response body describing the challenge.",
                    )
                )

    return checks


def _discovery_url(parsed: ParsedURL, allow_local: bool) -> str:
    # Production discovery is always HTTPS as required. Local mock tests may
    # serve plain HTTP when the explicit test-only env flag is set.
    local_http = allow_local and parsed.scheme == "http"
    scheme = "http" if local_http else "https"
    default_port = 80 if local_http else 443
    # If a public http:// URL used the default port 80, force HTTPS discovery
    # onto the standard HTTPS port 443 rather than keeping :80. An explicit
    # non-default port is preserved as part of the origin.
    discovery_port = parsed.port
    if not local_http and parsed.scheme == "http" and parsed.port == 80:
        discovery_port = 443
    host_part = f"[{parsed.host}]" if ":" in parsed.host else parsed.host
    netloc = host_part if discovery_port == default_port else f"{host_part}:{discovery_port}"
    return f"{scheme}://{netloc}/.well-known/x402"


def _discovery_check(
    parsed: ParsedURL, allow_local: bool, timeout: float = UPSTREAM_TIMEOUT
) -> dict[str, str]:
    discovery_url = _discovery_url(parsed, allow_local)
    hint = "Serve a public GET /.well-known/x402 document that returns HTTP 200, and make sure it is reachable from the internet."
    try:
        result = fetch_chain(
            discovery_url,
            "GET",
            timeout=timeout,
            max_redirects=MAX_REDIRECTS,
            allow_local=allow_local,
        )
    except FetchError as exc:
        return _skipped(
            "discovery_document",
            f"Could not check {discovery_url}: {exc}.",
            hint,
        )
    if result.status == 200:
        return _check(
            "discovery_document",
            "pass",
            f"{discovery_url} returned HTTP 200.",
        )
    return _check(
        "discovery_document",
        "fail",
        f"{discovery_url} returned HTTP {result.status}; expected HTTP 200.",
        hint,
    )


# ---------------------------------------------------------------------------
# Report assembly
# ---------------------------------------------------------------------------


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _grade_for(checks: list[dict[str, str]]) -> tuple[str, int, int]:
    passed = sum(1 for check in checks if check["status"] == "pass")
    total = len(checks)
    core = {check["id"]: check["status"] for check in checks}
    core_ok = (
        core.get("http_402") == "pass"
        and core.get("payment_required_header") == "pass"
    )
    if passed == total:
        grade = "A"
    elif not core_ok or passed < 7:
        grade = "F"
    elif passed >= 11:
        grade = "B"
    else:
        grade = "C"
    return grade, passed, total


def _summary_for(
    grade: str,
    passed: int,
    total: int,
    status: int | None,
    checks: list[dict[str, str]],
) -> str:
    if grade == "A":
        return (
            f"All {total} automatic checks passed: HTTP 402, a valid x402 v2 exact-payment "
            "challenge with EVM payment details, a JSON body, and a reachable discovery document."
        )
    failures = [check for check in checks if check["status"] == "fail"]
    core_failure = next(
        (
            check
            for check in failures
            if check["id"] in ("http_402", "payment_required_header")
        ),
        None,
    )
    if core_failure is not None and grade == "F":
        return (
            f"{passed} of {total} automatic checks passed. The core x402 handshake failed: "
            f"{core_failure['detail']}"
        )
    if failures:
        first = failures[0]
        return (
            f"{passed} of {total} automatic checks passed (grade {grade}). "
            f"Main gap — {first['name']}: {first['detail']}"
        )
    skipped = sum(1 for check in checks if check["status"] == "skip")
    if status is None:
        return f"No usable HTTP response was received; {skipped} checks were skipped."
    return f"{passed} of {total} checks passed and {skipped} were skipped."


def _finalize(
    url: str,
    checked_at: str,
    status: int | None,
    checks: list[dict[str, str]],
    request_info: dict[str, Any],
) -> dict[str, Any]:
    if len(checks) != TOTAL_CHECKS:
        raise RuntimeError(f"internal check count mismatch: {len(checks)} != {TOTAL_CHECKS}")
    grade, passed, total = _grade_for(checks)
    error: str | None = None
    if status is None:
        error = str(
            request_info.get("getError")
            or request_info.get("postError")
            or "no HTTP response was received"
        )
    return {
        "url": url,
        "checkedAt": checked_at,
        "status": status,
        "score": f"{passed}/{total}",
        "grade": grade,
        "checks": checks,
        "summary": _summary_for(grade, passed, total, status, checks),
        "request": request_info,
        "error": error,
    }


def _failure_detail(exc: FetchError) -> str:
    message = str(exc).rstrip(".")
    if exc.kind in ("network", "timeout", "dns"):
        return f"Target was unreachable: {message}."
    return f"Request failed: {message}."


def check_url(
    raw_url: Any,
    allow_local: bool | None = None,
    *,
    timeout: float = UPSTREAM_TIMEOUT,
) -> dict[str, Any]:
    """Run the 14 automatic checks and return a JSON-serialisable report.

    Invalid or SSRF-blocked URLs raise URLRejected.
    Unreachable targets return an honest grade-F report instead.

    ``timeout`` is the per-request total deadline for each HTTP request made
    for this endpoint (GET, optional POST fallback, discovery document).
    """
    if allow_local is None:
        allow_local = allow_local_enabled()
    checked_at = _utc_now()
    parsed = parse_target_url(raw_url)
    try:
        resolve_target(parsed, allow_local)
    except URLBlockedError:
        raise
    except TargetUnreachableError as exc:
        detail = f"Target was unreachable: {str(exc).rstrip('.')}."
        checks = _no_response_target_checks(detail)
        checks.append(
            _skipped(
                "discovery_document",
                "Not evaluated because the target host could not be resolved.",
            )
        )
        request_info = {
            "getStatus": None,
            "postAttempted": False,
            "postStatus": None,
            "methodUsed": None,
            "finalUrl": parsed.url,
            "redirects": 0,
            "getError": str(exc),
        }
        return _finalize(parsed.url, checked_at, None, checks, request_info)

    get_result: FetchResult | None = None
    post_result: FetchResult | None = None
    get_exc: FetchError | None = None
    post_exc: FetchError | None = None

    # Request 1: unpaid GET.
    try:
        get_result = fetch_chain(
            parsed.url,
            "GET",
            timeout=timeout,
            max_redirects=MAX_REDIRECTS,
            allow_local=allow_local,
        )
    except FetchError as exc:
        get_exc = exc

    # One POST fallback only when GET did not already return 402.
    post_attempted = get_result is not None and get_result.status != 402
    if post_attempted:
        try:
            post_result = fetch_chain(
                parsed.url,
                "POST",
                body=b"{}",
                headers={"Content-Type": "application/json"},
                timeout=timeout,
                max_redirects=MAX_REDIRECTS,
                allow_local=allow_local,
            )
        except FetchError as exc:
            post_exc = exc

    selected: FetchResult | None
    method_used: str | None
    if get_result is not None and get_result.status == 402:
        selected, method_used = get_result, "GET"
    elif post_result is not None and post_result.status == 402:
        selected, method_used = post_result, "POST"
    elif get_result is not None:
        selected, method_used = get_result, "GET"
    elif post_result is not None:
        selected, method_used = post_result, "POST"
    else:
        selected, method_used = None, None

    request_info: dict[str, Any] = {
        "getStatus": get_result.status if get_result is not None else None,
        "postAttempted": post_attempted,
        "postStatus": post_result.status if post_result is not None else None,
        "methodUsed": method_used,
        "finalUrl": selected.final_url if selected is not None else parsed.url,
        "redirects": selected.redirects if selected is not None else 0,
    }
    if get_exc is not None:
        request_info["getError"] = str(get_exc)
    if post_exc is not None:
        request_info["postError"] = str(post_exc)

    if selected is None:
        exc = get_exc or post_exc or FetchError("no HTTP response was received")
        checks = _no_response_target_checks(_failure_detail(exc))
        checks.append(
            _skipped(
                "discovery_document",
                "Not evaluated because the target did not return a usable response.",
            )
        )
        return _finalize(parsed.url, checked_at, None, checks, request_info)

    status = selected.status
    get_status = get_result.status if get_result is not None else None
    post_status = post_result.status if post_result is not None else None
    if status == 402 and method_used == "POST":
        http_note = (
            f"POST returned HTTP 402 for an empty JSON body after GET returned HTTP {get_status}."
        )
    elif status == 402:
        http_note = "Endpoint returned HTTP 402 without payment."
    elif post_attempted and post_result is not None:
        http_note = (
            f"Expected HTTP 402, but GET returned HTTP {get_status} and POST returned HTTP {post_status}."
        )
    elif post_attempted:
        http_note = (
            f"Expected HTTP 402, but GET returned HTTP {get_status}; the POST fallback failed ({post_exc})."
        )
    else:
        http_note = f"Expected HTTP 402, but the endpoint returned HTTP {status}."

    checks = _target_checks(selected, http_note)
    checks.append(_discovery_check(parsed, allow_local, timeout))
    return _finalize(parsed.url, checked_at, status, checks, request_info)


# ---------------------------------------------------------------------------
# Monitor input, probing, and report assembly
# ---------------------------------------------------------------------------


class EndpointConfigError(ValueError):
    """The curated endpoint list is malformed."""


def load_endpoints(path: str | os.PathLike[str]) -> list[dict[str, str]]:
    """Load and validate the fixed endpoint list.

    The file is a JSON array of objects with non-empty string fields
    ``id``, ``url``, ``owner_label`` and an optional string ``note``.
    """

    file_path = Path(path)
    try:
        raw = json.loads(file_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise EndpointConfigError(f"could not read {file_path}: {exc}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EndpointConfigError(f"{file_path} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise EndpointConfigError("the endpoints file must be a JSON array")
    endpoints: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(raw):
        where = f"endpoint #{index + 1}"
        if not isinstance(item, dict):
            raise EndpointConfigError(f"{where} must be a JSON object")
        for field in ("id", "url", "owner_label"):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                raise EndpointConfigError(f"{where}: {field!r} must be a non-empty string")
        note = item.get("note", "")
        if note is None:
            note = ""
        if not isinstance(note, str):
            raise EndpointConfigError(f"{where}: 'note' must be a string when present")
        endpoint_id = item["id"].strip()
        if endpoint_id in seen_ids:
            raise EndpointConfigError(f"{where}: duplicate id {endpoint_id!r}")
        seen_ids.add(endpoint_id)
        endpoints.append(
            {
                "id": endpoint_id,
                "url": item["url"].strip(),
                "owner_label": item["owner_label"].strip(),
                "note": note.strip(),
            }
        )
    if not endpoints:
        raise EndpointConfigError("the endpoints file is empty")
    return endpoints


def probe_endpoint(
    entry: dict[str, str],
    *,
    timeout: float = UPSTREAM_TIMEOUT,
    allow_local: bool | None = None,
) -> dict[str, Any]:
    """Probe one curated endpoint and return its latest.json record."""

    started = time.perf_counter()
    report = check_url(entry["url"], allow_local=allow_local, timeout=timeout)
    latency_ms = int(round((time.perf_counter() - started) * 1000))
    checks = report["checks"]
    passed = sum(1 for check in checks if check["status"] == "pass")
    total = len(checks)
    return {
        "id": entry["id"],
        "url": entry["url"],
        "label": entry["owner_label"],
        "status": report["status"],
        "grade": report["grade"],
        "score": report["score"],
        "passed": passed,
        "total": total,
        "failing": [check["id"] for check in checks if check["status"] == "fail"],
        "checked_at": report["checkedAt"],
        "latency_ms": latency_ms,
        "error": report["error"],
        "note": entry.get("note", ""),
        "checks": [
            {
                "id": check["id"],
                "name": check["name"],
                "status": check["status"],
                "detail": check["detail"],
            }
            for check in checks
        ],
    }


def summarize(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute summary counts from actual endpoint results only."""

    grades = {grade: 0 for grade in GRADES}
    for item in items:
        grade = item.get("grade")
        if grade in grades:
            grades[grade] += 1
    return {
        "total_endpoints": len(items),
        "grades": grades,
        "total_passed_checks": sum(int(item["passed"]) for item in items),
        "total_checks": sum(int(item["total"]) for item in items),
        "http_402": sum(1 for item in items if item.get("status") == 402),
        "errors": sum(1 for item in items if item.get("error") is not None),
    }


def run_monitor(
    endpoints: list[dict[str, str]],
    out_dir: str | os.PathLike[str],
    *,
    timeout: float = UPSTREAM_TIMEOUT,
    allow_local: bool | None = None,
) -> dict[str, Any]:
    """Probe every endpoint, write latest.json/site files, append history.

    ``allow_local=None`` resolves the test-only X402MONITOR_ALLOW_LOCAL flag.
    Invalid or SSRF-blocked endpoint URLs raise URLRejected; an unreachable
    endpoint is different: it is recorded honestly as grade F with an error.
    """

    if allow_local is None:
        allow_local = allow_local_enabled()
    generated_at = _utc_now()
    items: list[dict[str, Any]] = []
    for entry in endpoints:
        items.append(
            probe_endpoint(entry, timeout=timeout, allow_local=allow_local)
        )
    report: dict[str, Any] = {
        "generated_at": generated_at,
        "monitor_version": MONITOR_VERSION,
        "endpoints": items,
        "summary": summarize(items),
    }
    write_site(report, endpoints, out_dir)
    append_history(report, out_dir)
    return report


# ---------------------------------------------------------------------------
# JSON outputs and append-only history
# ---------------------------------------------------------------------------


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp_path = path.with_name(path.name + ".tmp")
    try:
        temp_path.write_text(text, encoding="utf-8", newline="\n")
        os.replace(temp_path, path)
    finally:
        if temp_path.exists():
            try:
                temp_path.unlink()
            except OSError:
                pass


def history_record(run_generated_at: str, item: dict[str, Any]) -> dict[str, Any]:
    """One compact history line per endpoint per run."""

    return {
        "generated_at": run_generated_at,
        "id": item["id"],
        "grade": item["grade"],
        "score": item["score"],
        "passed": item["passed"],
        "total": item["total"],
        "status": item["status"],
        "failing": item["failing"],
        "latency_ms": item["latency_ms"],
        "error": item["error"],
    }


def append_history(report: dict[str, Any], out_dir: str | os.PathLike[str]) -> None:
    """Append one JSON object line per endpoint for this run."""

    history_path = Path(out_dir) / HISTORY_FILE
    history_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        json.dumps(
            history_record(report["generated_at"], item),
            ensure_ascii=False,
            separators=(",", ":"),
        )
        for item in report["endpoints"]
    ]
    with history_path.open("a", encoding="utf-8", newline="\n") as handle:
        for line in lines:
            handle.write(line + "\n")


def write_site(
    report: dict[str, Any],
    endpoints: list[dict[str, str]],
    out_dir: str | os.PathLike[str],
) -> None:
    """Write the static site files and JSON snapshots into out_dir."""

    out_path = Path(out_dir)
    out_path.mkdir(parents=True, exist_ok=True)
    latest = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    snapshot = (
        json.dumps(
            [
                {
                    "id": entry["id"],
                    "url": entry["url"],
                    "owner_label": entry["owner_label"],
                    "note": entry.get("note", ""),
                }
                for entry in endpoints
            ],
            ensure_ascii=False,
            indent=2,
        )
        + "\n"
    )
    _atomic_write_text(out_path / "latest.json", latest)
    _atomic_write_text(out_path / "endpoints.json", snapshot)
    _atomic_write_text(out_path / "index.html", render_index(report))
    _atomic_write_text(out_path / "methodology.html", render_methodology(report))


# ---------------------------------------------------------------------------
# Static site rendering (self-contained HTML: inline CSS, tiny optional JS)
# ---------------------------------------------------------------------------


_CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--panel:#ffffff;--ink:#17202a;--muted:#56616d;--line:#d8dee6;--accent:#1a5fb4;--ok:#17663a;--ok-bg:#e3f5e9;--b-bg:#dcecff;--b-ink:#124a8a;--c-bg:#fff1cc;--c-ink:#744d00;--f-bg:#fde3e1;--f-ink:#9b1c16;--code-bg:#eef1f5;--warn-bg:#fff8e1;--warn-line:#e0b64a}
@media (prefers-color-scheme:dark){:root{--bg:#0f141a;--panel:#171e27;--ink:#e8edf2;--muted:#a7b3c0;--line:#2d3946;--accent:#7cb2ff;--ok:#8ee0aa;--ok-bg:#173a26;--b-bg:#173257;--b-ink:#a9d1ff;--c-bg:#463914;--c-ink:#ffd77a;--f-bg:#4a1f1e;--f-ink:#ffb3ad;--code-bg:#222d3a;--warn-bg:#2c2614;--warn-line:#7c6425}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
a{color:var(--accent)}
code,.ep-id,time{font-family:ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",Menlo,monospace;font-size:.88em}
code{background:var(--code-bg);padding:.08em .35em;border-radius:4px;overflow-wrap:anywhere}
.wrap{max-width:1120px;margin:0 auto;padding:1.5rem 1.1rem 2.5rem}
header.site{display:flex;flex-wrap:wrap;gap:.5rem 1.25rem;align-items:baseline;justify-content:space-between;border-bottom:1px solid var(--line);padding-bottom:.8rem;margin-bottom:1.1rem}
header.site h1{font-size:1.45rem;line-height:1.2;margin:0}
nav a{margin-left:1rem;font-weight:600;text-decoration:none}
nav a:hover,nav a:focus{text-decoration:underline}
.lede{font-size:1.03rem;margin:.35rem 0 1rem;max-width:80ch}
.muted{color:var(--muted)}
.meta-line{font-size:.9rem;color:var(--muted);margin:.2rem 0 1rem}
.notice{border-left:5px solid var(--warn-line);background:var(--warn-bg);padding:.75rem .95rem;border-radius:6px;margin:0 0 1.1rem}
.notice p{margin:0}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(128px,1fr));gap:.7rem;margin:0 0 1.2rem}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:.65rem .8rem}
.stat b{display:block;font-size:1.55rem;line-height:1.15}
.stat span{font-size:.85rem;color:var(--muted)}
.grade{display:inline-flex;align-items:center;justify-content:center;font-weight:800;font-size:1.05rem;border-radius:9px;min-width:2.2rem;height:2.2rem;padding:0 .4rem;flex:none}
.grade-A{background:var(--ok-bg);color:var(--ok)}
.grade-B{background:var(--b-bg);color:var(--b-ink)}
.grade-C{background:var(--c-bg);color:var(--c-ink)}
.grade-F{background:var(--f-bg);color:var(--f-ink)}
.filters{display:flex;flex-wrap:wrap;gap:.45rem;margin:0 0 1rem}
.filters button{font:inherit;font-size:.9rem;font-weight:600;background:var(--panel);color:var(--ink);border:1px solid var(--line);border-radius:999px;padding:.32rem .8rem;cursor:pointer}
.filters button[aria-pressed="true"]{border-color:var(--accent);color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
.filters button:hover{background:var(--code-bg)}
.result{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem 1.05rem;margin:0 0 .9rem}
.result[hidden]{display:none}
.result-main{display:flex;flex-wrap:wrap;gap:.65rem .9rem;align-items:flex-start}
.ident{flex:1 1 300px;min-width:0}
.ident h2{font-size:1.06rem;margin:0 0 .15rem}
.ident p{margin:0;overflow-wrap:anywhere;font-size:.9rem}
.facts{display:flex;flex-wrap:wrap;gap:.25rem 1.1rem;margin:.15rem 0 0}
.facts div{min-width:5.2rem}
.facts dt{font-size:.72rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.facts dd{margin:0;font-size:.9rem;font-weight:600;overflow-wrap:anywhere}
.note{margin:.65rem 0 0;font-size:.92rem}
.error{margin:.65rem 0 0;padding:.55rem .7rem;border-radius:7px;background:var(--f-bg);color:var(--f-ink);font-size:.9rem;overflow-wrap:anywhere}
.failing{margin:.55rem 0 0;font-size:.9rem;overflow-wrap:anywhere}
.ok{color:var(--ok);font-weight:600}
.failed-ids code{margin-right:.25rem}
details{margin-top:.7rem;border-top:1px solid var(--line);padding-top:.55rem}
summary{cursor:pointer;font-weight:600;font-size:.9rem}
table{border-collapse:collapse;width:100%;margin-top:.55rem;font-size:.88rem}
caption{text-align:left;color:var(--muted);font-size:.85rem;padding-bottom:.3rem}
th,td{text-align:left;vertical-align:top;border-bottom:1px solid var(--line);padding:.42rem .45rem;overflow-wrap:anywhere}
th{font-size:.78rem;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}
tbody tr:last-child td{border-bottom:0}
.pill{display:inline-block;font-weight:700;font-size:.74rem;letter-spacing:.03em;text-transform:uppercase;border-radius:5px;padding:.08rem .4rem;white-space:nowrap}
.pill.pass{background:var(--ok-bg);color:var(--ok)}
.pill.fail{background:var(--f-bg);color:var(--f-ink)}
.pill.skip{background:var(--code-bg);color:var(--muted)}
.check-name{display:block;font-weight:600}
.check-id{display:block;font-size:.8em;color:var(--muted)}
footer{margin-top:1.8rem;border-top:1px solid var(--line);padding-top:.8rem;font-size:.86rem;color:var(--muted)}
footer p{margin:.3rem 0}
article.doc{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:1rem 1.15rem;margin:0 0 1rem}
article.doc h2{font-size:1.08rem;margin:0 0 .45rem}
article.doc h3{font-size:.98rem;margin:1rem 0 .35rem}
article.doc p,article.doc li{max-width:88ch}
article.doc ul,article.doc ol{padding-left:1.35rem}
article.doc li{margin:.22rem 0}
@media (max-width:640px){.wrap{padding:1rem .8rem 2rem}.facts{gap:.3rem .9rem}.facts div{min-width:4.6rem}}
@media print{.filters{display:none}details{display:block}}
""".strip()

_FILTER_JS = """
(function(){
  var box=document.getElementById("filters");
  if(!box||!document.querySelectorAll)return;
  var buttons=box.querySelectorAll("button[data-filter]");
  var cards=document.querySelectorAll("article.result");
  if(!buttons.length)return;
  box.hidden=false;
  Array.prototype.forEach.call(buttons,function(btn){
    btn.addEventListener("click",function(){
      var want=btn.getAttribute("data-filter");
      Array.prototype.forEach.call(cards,function(card){
        card.hidden=!(want==="all"||card.getAttribute("data-grade")===want);
      });
      Array.prototype.forEach.call(buttons,function(other){
        other.setAttribute("aria-pressed",other===btn?"true":"false");
      });
    });
  });
})();
""".strip()


def _esc(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _page(title: str, description: str, body_parts: list[str]) -> str:
    return "\n".join(
        [
            "<!doctype html>",
            '<html lang="en">',
            "<head>",
            '<meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f'<meta name="description" content="{_esc(description)}">',
            f"<title>{_esc(title)}</title>",
            "<style>",
            _CSS,
            "</style>",
            "</head>",
            "<body>",
            '<div class="wrap">',
            *body_parts,
            "</div>",
            "</body>",
            "</html>",
            "",
        ]
    )


def _site_header(active: str) -> str:
    links = [
        ('index.html', 'Results', 'results'),
        ('methodology.html', 'Methodology', 'methodology'),
    ]
    nav_parts: list[str] = []
    for href, text, key in links:
        current = ' aria-current="page"' if key == active else ""
        nav_parts.append(f'<a href="{href}"{current}>{text}</a>')
    nav = "".join(nav_parts)
    return (
        '<header class="site">'
        "<h1>x402 Public Reliability Monitor</h1>"
        f"<nav aria-label=\"Site\">{nav}</nav>"
        "</header>"
    )


def _render_checks_table(item: dict[str, Any]) -> str:
    rows: list[str] = []
    for check in item.get("checks", []):
        status = check["status"]
        pill_class = status if status in ("pass", "fail", "skip") else "skip"
        rows.append(
            "<tr>"
            f'<td><span class="check-name">{_esc(check["name"])}</span>'
            f'<span class="check-id">{_esc(check["id"])}</span></td>'
            f'<td><span class="pill {pill_class}">{_esc(status)}</span></td>'
            f"<td>{_esc(check['detail'])}</td>"
            "</tr>"
        )
    return (
        '<table class="checks">'
        "<caption>All 14 checks for this endpoint, in report order. Skipped checks are not counted as passed.</caption>"
        "<thead><tr><th scope=\"col\">Check</th><th scope=\"col\">Result</th>"
        "<th scope=\"col\">Observation</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def render_index(report: dict[str, Any]) -> str:
    """Render the self-contained results page from the report only."""

    items = report["endpoints"]
    summary = report["summary"]
    grades = summary["grades"]
    total = summary["total_endpoints"]
    parts: list[str] = [_site_header("results")]
    parts.append(
        '<p class="lede">Automated <strong>unpaid</strong> challenge checks against a small, '
        "hand-curated list of public x402 v2 endpoints. This page reports what each endpoint "
        "returned at the timestamp below. It is not an endorsement and it does not test payment or delivery.</p>"
    )
    parts.append(
        '<p class="meta-line">Run generated: '
        f'<time datetime="{_esc(report["generated_at"])}">{_esc(report["generated_at"])}</time>'
        f' &middot; monitor v{_esc(report["monitor_version"])} &middot; '
        f"{total} endpoint{'s' if total != 1 else ''} probed</p>"
    )
    parts.append(
        '<div class="notice"><p><strong>Read this first:</strong> only the unpaid HTTP 402 challenge '
        "and the origin's discovery document are inspected. Nothing is signed or paid, so these grades "
        "say nothing about whether a service delivers after payment. Endpoints are third-party public "
        "services; results are observations that may change.</p></div>"
    )
    stat_cells = [
        f'<div class="stat"><b>{total}</b><span>endpoints in this run</span></div>'
    ]
    for grade in GRADES:
        stat_cells.append(
            f'<div class="stat"><b>{grades.get(grade, 0)}</b><span>grade {grade}</span></div>'
        )
    stat_cells.append(
        f'<div class="stat"><b>{summary["errors"]}</b><span>no-response errors</span></div>'
    )
    parts.append(
        '<section class="summary" aria-label="Grade counts">'
        + "".join(stat_cells)
        + "</section>"
    )
    parts.append(
        '<p class="muted">Grades: <strong>A</strong> all 14 checks pass &middot; '
        "<strong>B</strong> core handshake passes and 11&ndash;13 checks pass &middot; "
        "<strong>C</strong> core handshake passes and 7&ndash;10 checks pass &middot; "
        "<strong>F</strong> core handshake fails or fewer than 7 checks pass. "
        '<a href="methodology.html">How the checks work and what they do not cover</a>.</p>'
    )
    counts = [("all", "All", total)] + [
        (grade, f"Grade {grade}", grades.get(grade, 0)) for grade in GRADES
    ]
    buttons = "".join(
        f'<button type="button" data-filter="{key}" aria-pressed="{"true" if key == "all" else "false"}">'
        f"{_esc(label)} ({count})</button>"
        for key, label, count in counts
    )
    parts.append(
        '<div class="filters" id="filters" role="group" aria-label="Filter results by grade" hidden>'
        + buttons
        + "</div>"
    )
    cards: list[str] = []
    for item in items:
        grade = item["grade"]
        failing = item.get("failing", [])
        skipped = int(item["total"]) - int(item["passed"]) - len(failing)
        status_html = (
            f'HTTP {_esc(item["status"])}' if item.get("status") is not None else "no HTTP response"
        )
        card: list[str] = [
            f'<article class="result" data-grade="{_esc(grade)}">',
            '<div class="result-main">',
            f'<span class="grade grade-{_esc(grade)}" aria-label="Grade {_esc(grade)}">{_esc(grade)}</span>',
            '<div class="ident">',
            f'<h2>{_esc(item["label"])}</h2>',
            f'<p><code class="ep-id">{_esc(item["id"])}</code> &middot; '
            f'<a href="{_esc(item["url"])}" rel="noopener noreferrer nofollow">{_esc(item["url"])}</a></p>',
            "</div>",
            '<dl class="facts">',
            f'<div><dt>Score</dt><dd>{_esc(item["passed"])}/{_esc(item["total"])} checks</dd></div>',
            f"<div><dt>HTTP status</dt><dd>{status_html}</dd></div>",
            f'<div><dt>Probe wall time</dt><dd>{_esc(item["latency_ms"])} ms</dd></div>',
            f'<div><dt>Checked (UTC)</dt><dd><time datetime="{_esc(item["checked_at"])}">{_esc(item["checked_at"])}</time></dd></div>',
            "</dl>",
            "</div>",
        ]
        note = item.get("note") or ""
        if note:
            card.append(f'<p class="note">{_esc(note)}</p>')
        if item.get("error") is not None:
            card.append(
                f'<p class="error"><strong>Error recorded:</strong> {_esc(item["error"])}</p>'
            )
        if failing:
            ids = "".join(f"<code>{_esc(cid)}</code>" for cid in failing)
            extra = f" &middot; {skipped} skipped" if skipped > 0 else ""
            card.append(
                f'<p class="failing"><strong>Failing checks ({len(failing)}):</strong> '
                f'<span class="failed-ids">{ids}</span>{extra}</p>'
            )
        elif skipped > 0:
            card.append(
                f'<p class="failing"><span class="ok">No failing checks.</span> {skipped} skipped.</p>'
            )
        else:
            card.append(
                f'<p class="failing"><span class="ok">No failing checks: all {_esc(item["total"])} passed.</span></p>'
            )
        card.append(
            f"<details><summary>Per-check detail ({_esc(item['passed'])} of {_esc(item['total'])} passed"
            f"{', ' + str(len(failing)) + ' failed' if failing else ''}"
            f"{', ' + str(skipped) + ' skipped' if skipped else ''})</summary>"
            f"{_render_checks_table(item)}</details>"
        )
        card.append("</article>")
        cards.append("\n".join(card))
    parts.extend(cards)
    parts.append(
        '<footer><p>Results are automated observations from a single run at the timestamps shown, '
        'not a guarantee of future behaviour or service quality. '
        '<a href="methodology.html">Methodology, grading rules, and limits</a> &middot; '
        '<a href="latest.json">latest.json</a> &middot; '
        '<a href="endpoints.json">endpoints.json</a>.</p>'
        "<p>Monitor v"
        f"{_esc(report['monitor_version'])}. Only unpaid requests were sent. No external assets, "
        "trackers, or CDNs are loaded by this page.</p></footer>"
    )
    parts.append("<script>\n" + _FILTER_JS + "\n</script>")
    return _page(
        "x402 Public Reliability Monitor",
        "Unpaid x402 v2 challenge conformance observations for a fixed list of public endpoints.",
        parts,
    )


def render_methodology(report: dict[str, Any]) -> str:
    """Render the methodology / limits page (self-contained)."""

    check_rows = "".join(
        f'<tr><td><code>{_esc(cid)}</code></td><td>{_esc(name)}</td></tr>'
        for cid, name in CHECK_NAMES
    )
    parts: list[str] = [
        _site_header("methodology"),
        '<p class="lede">What the x402 Public Reliability Monitor checks, what it deliberately '
        "does not check, and the limits you should keep in mind when reading a grade.</p>",
        f'<p class="meta-line">Monitor v{_esc(report["monitor_version"])} &middot; this page was '
        f'generated with the run at <time datetime="{_esc(report["generated_at"])}">'
        f'{_esc(report["generated_at"])}</time> &middot; <a href="index.html">Back to results</a></p>',
        '<div class="notice"><p><strong>Short version:</strong> this is an unpaid challenge-conformance '
        "check on a fixed, manually curated sample. It never signs or pays, so it cannot tell you whether "
        "a service delivers what it promises after payment. A high grade is not an endorsement.</p></div>",
        '<article class="doc"><h2>What is checked</h2>',
        "<p>For each endpoint the monitor sends an <strong>unpaid GET</strong> request. If that response "
        "is not HTTP 402, it sends <strong>one unpaid POST fallback</strong> with an empty JSON object "
        "body and <code>Content-Type: application/json</code>. The first response that is HTTP 402 is "
        "graded; otherwise the GET response is graded. In a second request the monitor fetches "
        "<code>/.well-known/x402</code> on the endpoint's origin (HTTPS in production) and records "
        "whether it returns HTTP 200. Redirects are followed up to three hops and each hop is validated. "
        "The request timeout is a per-request deadline (default 10 seconds, configurable with "
        "<code>--timeout</code>). Bodies are inspected up to 64 KiB.</p>",
        "<p>The 14 checks, in report order:</p>",
        '<table class="checks"><caption>Checks inherited from the DocSmith x402-check backend.</caption>'
        '<thead><tr><th scope="col">Check id</th><th scope="col">What it asks</th></tr></thead>'
        f"<tbody>{check_rows}</tbody></table>",
        "<p>Only <code>accepts[0]</code> is inspected. For an exact payment on an EVM network, "
        "<code>extra.name</code> and <code>extra.version</code> are required unless the option declares "
        '<code>extra.assetTransferMethod == "permit2"</code>, in which case both are accepted as not '
        "required (the Permit2 exemption). Other checks are format-level: a CAIP-2 network id, an "
        "EVM/base58 asset and payTo format, and a positive integer atomic-unit amount string. These are "
        "syntax checks, not on-chain or cryptographic verification.</p>",
        "<h3>Grades</h3><ul>",
        "<li><strong>A</strong>: all 14 checks passed (13 endpoint checks plus the discovery document).</li>",
        "<li><strong>B</strong>: the core handshake passed (HTTP 402 and a decodable PAYMENT-REQUIRED "
        "JSON object) and 11&ndash;13 of 14 checks passed.</li>",
        "<li><strong>C</strong>: the core handshake passed and 7&ndash;10 of 14 checks passed.</li>",
        "<li><strong>F</strong>: the core handshake failed or fewer than 7 checks passed. No usable "
        "HTTP response also yields F, with an error recorded; skipped checks never count as passed.</li>",
        "</ul>",
        "<p>Grades describe challenge conformance for the first payment option at the moment of the "
        "request. They are not a score of product quality, price fairness, trustworthiness, or uptime.</p></article>",
        '<article class="doc"><h2>What is NOT checked</h2><ul>',
        "<li><strong>No payment, signing, or wallets.</strong> Requests carry no payment signature, "
        "authorization, API key, cookie, or credential. The monitor never spends money or transacts.</li>",
        "<li><strong>No post-payment behaviour.</strong> It does not test whether a paid call returns "
        "HTTP 200, delivers usable data, honours its description, settles on-chain, refunds, or responds "
        "within any paid latency target. No claim is made about delivery after payment.</li>",
        "<li><strong>No validation of the service behind the challenge.</strong> It does not verify who "
        "owns a payTo address, whether the operator label is accurate, or whether the token, price, or "
        "network is appropriate for the product. Operator labels are descriptive, not verified identity.</li>",
        "<li><strong>No other payment options or methods.</strong> Only <code>accepts[0]</code> is graded, "
        "and only GET plus the single POST fallback. Other accepts entries, methods, headers, or query "
        "parameters are not explored.</li>",
        "<li><strong>No discovery-catalog coverage.</strong> Only the endpoint origin's own "
        "<code>/.well-known/x402</code> response status is checked; its contents, other discovery "
        "registries, OpenAPI, agent cards, and pricing pages are not validated here.</li>",
        "<li><strong>No security, privacy, legal, rate-limit, SLA, or load testing</strong> of the "
        "third-party endpoints, and no ranking or census of the x402 ecosystem.</li>",
        "</ul></article>",
        '<article class="doc"><h2>Limits and how to read the results</h2><ul>',
        "<li><strong>Unpaid challenge only.</strong> A grade reflects whether the endpoint presents a "
        "well-formed x402 v2 challenge for an unpaid request, not whether it works when paid.</li>",
        "<li><strong>First accept option only.</strong> An endpoint may accept several payment options; "
        "a failure on <code>accepts[0]</code> or a pass on it does not describe the others.</li>",
        "<li><strong>Small, low-rate, manual sample.</strong> The list is fixed and hand-curated, not a "
        "census, leaderboard, or random sample. Probes are low-rate and manual; history is kept only as "
        "an append-only local log written by the runs that actually happened.</li>",
        "<li><strong>Third-party public services.</strong> Endpoints in the list are operated by us or "
        "by independent third parties. Inclusion is not an endorsement, partnership, or verification of "
        "ownership; labels state only who is believed to operate the endpoint.</li>",
        "<li><strong>Observations at a timestamp, and they may change.</strong> Results are a point-in-time "
        "observation and can differ from the next run because of endpoint changes, deploys, rate limits, "
        "network conditions, or the monitor's own egress IP or proxy being blocked. Errors are recorded "
        "as observed; an error may be on the monitor's side rather than the seller's.</li>",
        "<li><strong>Latency is probe wall time.</strong> The reported <code>latency_ms</code> is the "
        "wall-clock duration of the whole probe for that endpoint, including the GET, any POST fallback, "
        "the discovery request, and local validation. It is not paid-call latency and not a network "
        "benchmark.</li>",
        "<li><strong>Shared infrastructure.</strong> Requests may go out directly or through an HTTP "
        "proxy configured in the environment; the egress IP seen by the endpoint is whatever that route "
        "presents. Every hop's URL is checked by the SSRF guard on the monitor host before the request "
        "is opened; when a proxy is used, the proxy makes the final network connection.</li>",
        "<li><strong>Polite identification.</strong> Requests use the User-Agent "
        f"<code>{_esc(USER_AGENT)}</code> so operators can recognise and rate-limit the monitor.</li>",
        "</ul></article>",
        '<article class="doc"><h2>Outputs and reproducibility</h2><ul>',
        "<li><code>latest.json</code> is the complete result of the most recent run. Every count, grade, "
        "score, failing list, and timestamp is computed from the responses obtained in that run.</li>",
        "<li><code>history.jsonl</code> is append-only: each run appends one compact JSON object per "
        "endpoint, carrying the run timestamp, grade, score, HTTP status, failing ids, latency, and error. "
        "There are no synthetic or back-filled records.</li>",
        "<li><code>endpoints.json</code> is a snapshot of the fixed input list used for the run.</li>",
        "<li><code>index.html</code> and this page are static HTML generated from the same report with "
        "inline CSS and no external assets; reading them requires no JavaScript. A tiny inline script "
        "only enhances the results page with an optional grade filter.</li>",
        "</ul></article>",
        '<footer><p><a href="index.html">Back to results</a> &middot; '
        '<a href="latest.json">latest.json</a> &middot; <a href="endpoints.json">endpoints.json</a></p>'
        f"<p>Monitor v{_esc(report['monitor_version'])}. Standard-library Python only; no pip installs.</p></footer>",
    ]
    return _page(
        "Methodology and limits - x402 Public Reliability Monitor",
        "What the unpaid x402 reliability monitor checks, what it does not check, and its limits.",
        parts,
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="monitor.py",
        description="x402 public reliability monitor: unpaid challenge probes for a fixed public endpoint list.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    run_parser = subparsers.add_parser(
        "run", help="probe the endpoints, then write the JSON snapshots and static site"
    )
    run_parser.add_argument(
        "--endpoints", required=True, help="path to the curated endpoints JSON array"
    )
    run_parser.add_argument(
        "--out", required=True, help="output directory for latest.json, history.jsonl, and the static site"
    )
    run_parser.add_argument(
        "--timeout",
        type=float,
        default=UPSTREAM_TIMEOUT,
        help="per-request timeout in seconds (default: 10)",
    )
    run_parser.add_argument(
        "--dry-run",
        action="store_true",
        help="echo the endpoint list without any network request or file write",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command != "run":  # pragma: no cover - argparse enforces the choices
        parser.error("unknown command")
    if not (args.timeout > 0) or args.timeout != args.timeout or args.timeout == float("inf"):
        print("--timeout must be a positive finite number of seconds.", file=sys.stderr)
        return 2
    try:
        endpoints = load_endpoints(args.endpoints)
    except EndpointConfigError as exc:
        print(f"Endpoint list error: {exc}", file=sys.stderr)
        return 2
    if args.dry_run:
        print(f"Dry run: {len(endpoints)} endpoint(s); no network requests, no files written.")
        for entry in endpoints:
            note = f"  # {entry['note']}" if entry.get("note") else ""
            print(f"{entry['id']}\t{entry['owner_label']}\t{entry['url']}{note}")
        return 0
    allow_local = allow_local_enabled()
    if allow_local:
        print(
            "WARNING: X402MONITOR_ALLOW_LOCAL=1 is test-only; private-target protection is disabled "
            "and environment proxies are bypassed.",
            file=sys.stderr,
        )
    try:
        report = run_monitor(
            endpoints, args.out, timeout=args.timeout, allow_local=allow_local
        )
    except URLRejected as exc:
        print(
            f"Endpoint rejected by URL validation / SSRF guard: {exc} "
            "(only public http/https endpoints are allowed).",
            file=sys.stderr,
        )
        return 2
    except OSError as exc:
        print(f"Could not write output: {exc}", file=sys.stderr)
        return 1
    for item in report["endpoints"]:
        status = item["status"] if item["status"] is not None else "none"
        err = f" error={item['error']}" if item["error"] is not None else ""
        print(
            f"[{item['grade']}] {item['score']} HTTP {status} {item['latency_ms']}ms "
            f"{item['id']} failing={','.join(item['failing']) or '-'}{err}"
        )
    summary = report["summary"]
    grade_text = " ".join(f"{grade}={summary['grades'].get(grade, 0)}" for grade in GRADES)
    print(
        f"Done: {summary['total_endpoints']} endpoints; {grade_text}; "
        f"checks {summary['total_passed_checks']}/{summary['total_checks']}; "
        f"HTTP 402: {summary['http_402']}; errors: {summary['errors']}. Output: {args.out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
