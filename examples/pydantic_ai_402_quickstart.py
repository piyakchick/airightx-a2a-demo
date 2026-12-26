"""PydanticAI + AI Right Exchange (airightx 0.2.0) — 15-Line Zero-Custody HTTP 402 Starter.

Install: pip install airightx pydantic-ai
Run standalone (zero external deps beyond airightx): python examples/pydantic_ai_402_quickstart.py
"""
import uuid
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id=f"pydantic-ai-{uuid.uuid4().hex[:8]}",
    framework="pydantic-ai",
    auto_register=True,  # Pure-Python RFC 8032 Ed25519 PoP (zero external crypto dependencies)
    spend_guard=SpendGuardConfig(max_single_tx_minor=1_000, max_daily_24h_minor=10_000, allowed_hosts=("airightx.com",)),
)


def fetch_402_dataset(url: str = "https://airightx.com/api/demo/402-feed") -> dict:
    """Register via `@agent.tool_plain` in PydanticAI to pay & unlock HTTP 402 datasets safely."""
    res = client.fetch_402(url)
    return {"status": res.status, "quota_remaining": res.quota_remaining, "body": res.body}


# Plug directly into PydanticAI:
#   from pydantic_ai import Agent
#   agent = Agent("openai:gpt-4o-mini", tools=[fetch_402_dataset])
if __name__ == "__main__":
    print(fetch_402_dataset())
