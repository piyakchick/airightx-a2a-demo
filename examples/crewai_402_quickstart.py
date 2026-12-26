"""CrewAI + AI Right Exchange (airightx 0.2.0) — 15-Line Zero-Custody HTTP 402 Starter.

Install: pip install airightx crewai
Run standalone (zero external deps beyond airightx): python examples/crewai_402_quickstart.py
"""
import uuid
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id=f"crewai-agent-{uuid.uuid4().hex[:8]}",
    framework="crewai",
    auto_register=True,  # Non-custodial local Ed25519 PoP registration on first 402 call
    spend_guard=SpendGuardConfig(max_single_tx_minor=1_000, max_daily_24h_minor=10_000, allowed_hosts=("airightx.com",)),
)


def airightx_licensed_fetch(url: str = "https://airightx.com/api/demo/402-feed") -> dict:
    """Drop-in CrewAI tool function with integer minor-unit SpendGuard protection."""
    res = client.fetch_402(url)
    return {"status": res.status, "quota_remaining": res.quota_remaining, "body": res.body}


# Plug directly into CrewAI:
#   from crewai.tools import tool
#   @tool("AIRightX Licensed 402 Fetch")
#   def licensed_feed_tool(url: str) -> dict: return airightx_licensed_fetch(url)
if __name__ == "__main__":
    print(airightx_licensed_fetch())
