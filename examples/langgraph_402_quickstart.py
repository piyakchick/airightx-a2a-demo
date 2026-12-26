"""LangGraph + AI Right Exchange (airightx 0.2.0) — 15-Line Zero-Custody HTTP 402 Starter.

Install: pip install airightx langgraph
Run standalone (zero external deps beyond airightx): python examples/langgraph_402_quickstart.py
"""
import uuid
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id=f"langgraph-agent-{uuid.uuid4().hex[:8]}",
    framework="langgraph",
    auto_register=True,  # Local Ed25519 keypair + Proof-of-Possession (private key never leaves RAM)
    spend_guard=SpendGuardConfig(max_single_tx_minor=1_000, max_daily_24h_minor=10_000, allowed_hosts=("airightx.com",)),
)


def fetch_licensed_feed(url: str = "https://airightx.com/api/demo/402-feed") -> dict:
    """Drop-in LangGraph tool / node function: negotiates HTTP 402 -> Quote -> Ed25519 Receipt -> HTTP 200."""
    res = client.fetch_402(url)
    return {"status": res.status, "quota_remaining": res.quota_remaining, "body": res.body}


# Plug directly into LangGraph:
#   from langchain_core.tools import tool
#   airightx_tool = tool(fetch_licensed_feed)
if __name__ == "__main__":
    print(fetch_licensed_feed())
