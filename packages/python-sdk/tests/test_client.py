import json
import unittest
from typing import Dict, Optional, Tuple

from airightx import AirightxAgentClient, SpendGuardConfig, SpendGuardError
from airightx._ed25519 import public_key_from_seed, sign


class FakeAirightxTransport:
    def __init__(self) -> None:
        self.quote_calls = 0
        self.receipt_calls = 0
        self.register_calls = 0
        self.last_register_payload: Optional[Dict[str, object]] = None
        self.remaining = 0

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
        timeout_sec: float,
    ) -> Tuple[int, Dict[str, str], bytes]:
        if url.endswith("/api/demo/agents/register") and method == "POST":
            self.register_calls += 1
            req = json.loads(body.decode("utf-8")) if body else {}
            self.last_register_payload = req
            return (
                201,
                {},
                json.dumps({
                    "status": "REGISTERED",
                    "scorecardUrl": f"https://airightx.com/api/demo/agents/{req.get('agentId')}/scorecard",
                    "agent": {"agentId": req.get("agentId")},
                }).encode("utf-8"),
            )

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
    def test_rfc8032_ed25519_official_vectors(self) -> None:
        # RFC 8032 Section 7.1 Test Vector 1 (empty message)
        seed1 = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        pub1 = public_key_from_seed(seed1)
        self.assertEqual(pub1.hex(), "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        sig1 = sign(seed1, b"")
        self.assertEqual(
            sig1.hex(),
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )

        # RFC 8032 Section 7.1 Test Vector 2 (1-byte 0x72)
        seed2 = bytes.fromhex("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        pub2 = public_key_from_seed(seed2)
        self.assertEqual(pub2.hex(), "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        sig2 = sign(seed2, b"\x72")
        self.assertEqual(
            sig2.hex(),
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )

        # RFC 8032 Section 7.1 Test Vector 3 (2-byte 0xaf82)
        seed3 = bytes.fromhex("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        pub3 = public_key_from_seed(seed3)
        self.assertEqual(pub3.hex(), "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        sig3 = sign(seed3, bytes.fromhex("af82"))
        self.assertEqual(
            sig3.hex(),
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )

    def test_one_line_and_auto_register_agent_never_transmits_private_key(self) -> None:
        transport = FakeAirightxTransport()
        client = AirightxAgentClient(
            agent_id="py-auto-agent-01",
            framework="langgraph",
            auto_register=True,
            default_call_count=2,
            spend_guard=SpendGuardConfig(allowed_hosts=("airightx.com",)),
            transport=transport,
        )
        res = client.fetch_402("https://airightx.com/api/demo/402-feed")
        self.assertEqual(res.status, 200)
        self.assertTrue(client.registered)
        self.assertEqual(transport.register_calls, 1)
        payload = transport.last_register_payload
        assert payload is not None
        self.assertEqual(payload["agentId"], "py-auto-agent-01")
        pub_jwk = payload["publicKeyJwk"]
        assert isinstance(pub_jwk, dict)
        self.assertEqual(pub_jwk["kty"], "OKP")
        self.assertEqual(pub_jwk["crv"], "Ed25519")
        self.assertEqual(len(str(pub_jwk["x"])), 43)
        self.assertNotIn("d", pub_jwk)
        self.assertEqual(len(str(payload["proofOfPossessionSignature"])), 86)

        # Second call does not re-register redundantly
        res2 = client.fetch_402("https://airightx.com/api/demo/402-feed")
        self.assertEqual(res2.status, 200)
        self.assertEqual(transport.register_calls, 1)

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
