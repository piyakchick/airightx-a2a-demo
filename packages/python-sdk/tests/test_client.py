import json
import unittest
from typing import Dict, Optional, Tuple

from airightx import AirightxAgentClient, SpendGuardConfig, SpendGuardError


class FakeAirightxTransport:
    def __init__(self) -> None:
        self.quote_calls = 0
        self.receipt_calls = 0
        self.remaining = 0

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout_sec: float,
    ) -> Tuple[int, Dict[str, str], bytes]:
        if url.endswith("/api/demo/402-feed") and method == "GET":
            if headers.get("X-IAE-License-Receipt") == "rcpt-header-valid" and self.remaining > 0:
                self.remaining -= 1
                return (
                    200,
                    {"x-iae-quota-remaining": str(self.remaining)},
                    json.dumps({"unlocked": True, "remaining": self.remaining}).encode("utf-8"),
                )
            return (
                402,
                {},
                json.dumps({
                    "assetCode": "SEMI-HBM4-SUPPLY",
                    "quoteEndpoint": "https://airightx.com/api/demo/quotes",
                    "receiptEndpoint": "https://airightx.com/api/demo/receipts",
                }).encode("utf-8"),
            )

        if url.endswith("/api/demo/quotes") and method == "POST":
            self.quote_calls += 1
            req = json.loads(body.decode("utf-8")) if body else {}
            calls = int(req.get("callCount", 10))
            return (
                201,
                {},
                json.dumps({
                    "kid": "k1",
                    "quoteSignature": "sig",
                    "quote": {
                        "quoteId": "qt-1",
                        "totalMinorUnits": 500 + 25 * calls,
                        "currency": "USD",
                        "callCount": calls,
                        "policySnapshotHash": "a" * 64,
                    },
                }).encode("utf-8"),
            )

        if url.endswith("/api/demo/receipts") and method == "POST":
            self.receipt_calls += 1
            req = json.loads(body.decode("utf-8")) if body else {}
            self.remaining = int(req["quote"]["callCount"])
            return (
                201,
                {},
                json.dumps({
                    "receiptHeader": "rcpt-header-valid",
                    "receipt": {"payload": {"callCount": self.remaining}},
                }).encode("utf-8"),
            )

        if url.endswith("/.well-known/openai-tools.json"):
            return 200, {}, json.dumps({"schema": "openai-function-calling-v1", "tools": [{"type": "function"}]}).encode("utf-8")

        return 404, {}, json.dumps({"error": "NOT_FOUND"}).encode("utf-8")


class AirightxPythonClientTests(unittest.TestCase):
    def test_auto_402_negotiation_and_quota_cache_reuse(self) -> None:
        transport = FakeAirightxTransport()
        client = AirightxAgentClient(
            agent_id="py-agent-01",
            default_call_count=3,
            spend_guard=SpendGuardConfig(max_single_tx_minor=1_000, max_daily_24h_minor=5_000, allowed_hosts=("airightx.com",)),
            transport=transport,
        )

        r1 = client.fetch_402("https://airightx.com/api/demo/402-feed")
        self.assertEqual(r1.status, 200)
        self.assertFalse(r1.used_cached_receipt)
        self.assertEqual(r1.quota_remaining, 2)
        self.assertEqual(transport.quote_calls, 1)
        self.assertEqual(transport.receipt_calls, 1)

        # Second call reuses cached receipt without minting another quote
        r2 = client.fetch_402("https://airightx.com/api/demo/402-feed")
        self.assertEqual(r2.status, 200)
        self.assertTrue(r2.used_cached_receipt)
        self.assertEqual(r2.quota_remaining, 1)
        self.assertEqual(transport.quote_calls, 1)

    def test_spend_guard_blocks_over_cap_quote_before_committing(self) -> None:
        transport = FakeAirightxTransport()
        client = AirightxAgentClient(
            default_call_count=10,
            spend_guard=SpendGuardConfig(max_single_tx_minor=200, max_daily_24h_minor=200),
            transport=transport,
        )
        with self.assertRaises(SpendGuardError) as ctx:
            client.fetch_402("https://airightx.com/api/demo/402-feed")
        self.assertEqual(ctx.exception.code, "SINGLE_TX_CAP_EXCEEDED")
        self.assertEqual(transport.receipt_calls, 0)

    def test_host_allowlist_and_openai_tools_pack(self) -> None:
        transport = FakeAirightxTransport()
        client = AirightxAgentClient(
            spend_guard=SpendGuardConfig(allowed_hosts=("airightx.com",)),
            transport=transport,
        )
        with self.assertRaises(SpendGuardError) as ctx:
            client.fetch_402("https://attacker.example/api/data")
        self.assertEqual(ctx.exception.code, "HOST_NOT_ALLOWLISTED")

        pack = client.get_openai_tools()
        self.assertEqual(pack["schema"], "openai-function-calling-v1")


if __name__ == "__main__":
    unittest.main()
