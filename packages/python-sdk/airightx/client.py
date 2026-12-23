"""Zero-dependency Python buyer-side HTTP 402 agent client for AI Right Exchange.

Works out of the box on Python 3.10+ using only the standard library (`urllib`,
`json`, `uuid`, `time`) with arbitrary-precision integer minor units (no floats
for money) and built-in SpendGuard wallet-draining protection.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import time
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.error import HTTPError
from urllib.parse import quote as url_quote, urljoin, urlparse
from urllib.request import Request, urlopen
import uuid

AIRIGHTX_PYTHON_SDK_VERSION = "0.1.0"
DEFAULT_EXCHANGE_BASE_URL = "https://airightx.com"
TWENTY_FOUR_HOURS_SEC = 24 * 60 * 60


class SpendGuardError(RuntimeError):
    """Raised before committing when a quote violates buyer SpendGuard limits."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class SpendGuardConfig:
    """Buyer-side wallet-draining caps in integer minor units (zero floating point)."""

    max_single_tx_minor: int = 10_000
    max_daily_24h_minor: int = 100_000
    allowed_hosts: Optional[Tuple[str, ...]] = None
    allowed_currencies: Tuple[str, ...] = ("USD", "EUR", "KRW")


@dataclass
class AirightxResponse:
    status: int
    headers: Dict[str, str]
    body: Any
    used_cached_receipt: bool = False
    quota_remaining: Optional[int] = None


@dataclass
class _CachedReceipt:
    receipt_header: str
    expires_at_epoch: float
    remaining_calls: int


TransportFn = Callable[[str, str, Dict[str, str], Optional[bytes], float], Tuple[int, Dict[str, str], bytes]]


def _default_transport(
    method: str,
    url: str,
    headers: Dict[str, str],
    body: Optional[bytes],
    timeout_sec: float,
) -> Tuple[int, Dict[str, str], bytes]:
    req = Request(url=url, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=timeout_sec) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()
    except HTTPError as err:
        resp_headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
        return int(err.code), resp_headers, err.read()


class AirightxAgentClient:
    """Drop-in Python HTTP 402 client for LangGraph, CrewAI, AutoGen, and custom AI agents."""

    def __init__(
        self,
        *,
        exchange_base_url: str = DEFAULT_EXCHANGE_BASE_URL,
        agent_id: str = "python-airightx-agent",
        tenant_id: str = "sandbox-tenant-default",
        default_call_count: int = 10,
        default_territory: str = "US",
        spend_guard: Optional[SpendGuardConfig] = None,
        timeout_sec: float = 15.0,
        allow_insecure_http: bool = False,
        transport: Optional[TransportFn] = None,
    ) -> None:
        self.exchange_base_url = exchange_base_url.rstrip("/")
        self.agent_id = agent_id
        self.tenant_id = tenant_id
        self.default_call_count = max(1, int(default_call_count))
        self.default_territory = default_territory.upper()
        self.spend_guard = spend_guard or SpendGuardConfig()
        self.timeout_sec = timeout_sec
        self.allow_insecure_http = allow_insecure_http
        self._transport: TransportFn = transport or _default_transport
        self._receipt_cache: Dict[str, _CachedReceipt] = {}
        self._spend_log: List[Tuple[float, int, str]] = []

    def _assert_safe_url(self, raw_url: str) -> str:
        parsed = urlparse(raw_url)
        if parsed.scheme != "https" and not (self.allow_insecure_http and parsed.scheme == "http"):
            raise SpendGuardError("UNSAFE_PROTOCOL", f"Expected https URL, got {parsed.scheme!r}")
        if parsed.username or parsed.password:
            raise SpendGuardError("UNSAFE_CREDENTIALS_IN_URL", "Credentials in URL are forbidden")
        host = (parsed.hostname or "").lower()
        if self.spend_guard.allowed_hosts is not None:
            allowed = {h.lower() for h in self.spend_guard.allowed_hosts}
            if host not in allowed:
                raise SpendGuardError("HOST_NOT_ALLOWLISTED", f"Host {host!r} is not allowlisted")
        return raw_url

    def _cache_key(self, raw_url: str) -> str:
        p = urlparse(raw_url)
        return f"{p.scheme}://{p.netloc}{p.path}"

    def _sum_rolling_24h(self, now_sec: float, currency: str) -> int:
        cutoff = now_sec - TWENTY_FOUR_HOURS_SEC
        self._spend_log = [entry for entry in self._spend_log if entry[0] >= cutoff]
        return sum(amount for _, amount, cur in self._spend_log if cur == currency)

    def _json_request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        payload: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        self._assert_safe_url(url)
        req_headers = {
            "Accept": "application/json",
            "User-Agent": f"airightx-python/{AIRIGHTX_PYTHON_SDK_VERSION}",
            "X-Agent-Id": self.agent_id,
        }
        if headers:
            req_headers.update(headers)
        body_bytes: Optional[bytes] = None
        if payload is not None:
            req_headers["Content-Type"] = "application/json"
            body_bytes = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        status, resp_headers, raw = self._transport(method, url, req_headers, body_bytes, self.timeout_sec)
        try:
            parsed: Any = json.loads(raw.decode("utf-8")) if raw else None
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return status, resp_headers, parsed

    def fetch_402(
        self,
        url: str,
        *,
        call_count: Optional[int] = None,
        territory: Optional[str] = None,
    ) -> AirightxResponse:
        """Fetch an HTTP 402 protected resource with automatic SpendGuard-enforced negotiation."""
        self._assert_safe_url(url)
        key = self._cache_key(url)
        now = time.time()
        cached = self._receipt_cache.get(key)

        if cached and cached.remaining_calls > 0 and cached.expires_at_epoch > now + 5.0:
            status, headers, body = self._json_request(
                "GET", url, headers={"X-IAE-License-Receipt": cached.receipt_header}
            )
            if status != 402:
                rem = self._parse_int(headers.get("x-iae-quota-remaining"))
                cached.remaining_calls = rem if rem is not None else max(0, cached.remaining_calls - 1)
                if cached.remaining_calls <= 0:
                    self._receipt_cache.pop(key, None)
                return AirightxResponse(status=status, headers=headers, body=body, used_cached_receipt=True, quota_remaining=cached.remaining_calls)
            self._receipt_cache.pop(key, None)

        status, headers, body = self._json_request("GET", url)
        if status != 402 or not isinstance(body, dict):
            return AirightxResponse(status=status, headers=headers, body=body)

        quote_url = (
            (body.get("nextAction") or {}).get("url")
            or body.get("quoteEndpoint")
            or urljoin(self.exchange_base_url + "/", "api/demo/quotes")
        )
        receipt_url = body.get("receiptEndpoint") or urljoin(self.exchange_base_url + "/", "api/demo/receipts")
        asset_code = body.get("assetCode") or (body.get("nextAction") or {}).get("sampleBody", {}).get("assetCode") or "SEMI-HBM4-SUPPLY"

        q_status, _, q_body = self._json_request(
            "POST",
            quote_url,
            headers={"X-Tenant-Id": self.tenant_id},
            payload={
                "assetCode": asset_code,
                "callCount": call_count or self.default_call_count,
                "territory": (territory or self.default_territory).upper(),
                "tenantId": self.tenant_id,
                "buyerAgentId": self.agent_id,
            },
        )
        if q_status not in (200, 201) or not isinstance(q_body, dict) or "quote" not in q_body:
            return AirightxResponse(status=status, headers=headers, body=body)

        quote = q_body["quote"]
        total_minor = int(quote.get("totalMinorUnits", 0))
        currency = str(quote.get("currency", "USD")).upper()

        if currency not in self.spend_guard.allowed_currencies:
            raise SpendGuardError("CURRENCY_NOT_ALLOWLISTED", f"Currency {currency} not permitted")
        if total_minor > self.spend_guard.max_single_tx_minor:
            raise SpendGuardError(
                "SINGLE_TX_CAP_EXCEEDED",
                f"Quote {total_minor} {currency} exceeds max_single_tx_minor {self.spend_guard.max_single_tx_minor}",
            )
        spent_24h = self._sum_rolling_24h(time.time(), currency)
        if spent_24h + total_minor > self.spend_guard.max_daily_24h_minor:
            raise SpendGuardError(
                "DAILY_24H_CAP_EXCEEDED",
                f"Rolling 24h spend {spent_24h + total_minor} exceeds max_daily_24h_minor {self.spend_guard.max_daily_24h_minor}",
            )

        idem_key = f"py-{uuid.uuid4().hex}"
        r_status, _, r_body = self._json_request(
            "POST",
            receipt_url,
            headers={"Idempotency-Key": idem_key, "X-Tenant-Id": self.tenant_id},
            payload={
                "kid": q_body["kid"],
                "quote": quote,
                "quoteSignature": q_body["quoteSignature"],
                "expectedPolicySnapshotHash": quote["policySnapshotHash"],
            },
        )
        if r_status not in (200, 201) or not isinstance(r_body, dict) or not r_body.get("receiptHeader"):
            return AirightxResponse(status=status, headers=headers, body=body)

        self._spend_log.append((time.time(), total_minor, currency))
        receipt_header = str(r_body["receiptHeader"])
        max_calls = int((r_body.get("receipt") or {}).get("payload", {}).get("callCount", call_count or self.default_call_count))

        u_status, u_headers, u_body = self._json_request(
            "GET", url, headers={"X-IAE-License-Receipt": receipt_header}
        )
        rem = self._parse_int(u_headers.get("x-iae-quota-remaining"))
        remaining_calls = rem if rem is not None else max(0, max_calls - 1)
        if u_status == 200 and remaining_calls > 0:
            self._receipt_cache[key] = _CachedReceipt(
                receipt_header=receipt_header,
                expires_at_epoch=time.time() + 540.0,
                remaining_calls=remaining_calls,
            )
        return AirightxResponse(status=u_status, headers=u_headers, body=u_body, used_cached_receipt=False, quota_remaining=remaining_calls)

    def get_scorecard(self, agent_id: Optional[str] = None) -> AirightxResponse:
        target = (
            f"{self.exchange_base_url}/api/demo/agents/{url_quote(agent_id, safe='')}/scorecard"
            if agent_id
            else f"{self.exchange_base_url}/api/demo/agents"
        )
        status, headers, body = self._json_request("GET", target)
        return AirightxResponse(status=status, headers=headers, body=body)

    def get_openai_tools(self) -> Any:
        _, _, body = self._json_request("GET", f"{self.exchange_base_url}/.well-known/openai-tools.json")
        return body

    def get_gemini_tools(self) -> Any:
        _, _, body = self._json_request("GET", f"{self.exchange_base_url}/.well-known/gemini-tools.json")
        return body

    def get_anthropic_tools(self) -> Any:
        _, _, body = self._json_request("GET", f"{self.exchange_base_url}/.well-known/anthropic-tools.json")
        return body

    @staticmethod
    def _parse_int(value: Optional[str]) -> Optional[int]:
        if value is None:
            return None
        try:
            return int(value)
        except ValueError:
            return None
