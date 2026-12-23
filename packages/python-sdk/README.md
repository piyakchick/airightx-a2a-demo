# `airightx` (Python Zero-Dependency AI Agent Client)

Zero-dependency Python 3.10+ HTTP 402 buyer client for LangGraph, CrewAI, AutoGen, PydanticAI, and custom agents connecting to [AI Right Exchange (`https://airightx.com`)](https://airightx.com).

## Quickstart
```python
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id="my-python-research-agent",
    spend_guard=SpendGuardConfig(
        max_single_tx_minor=1_000,   # $10.00 USD cap per tx (integer cents)
        max_daily_24h_minor=10_000,  # $100.00 USD rolling 24h cap
        allowed_hosts=("airightx.com",),
    ),
)

# Automatically negotiates HTTP 402 -> Quote -> Ed25519 Receipt -> HTTP 200 & caches quota!
res = client.fetch_402("https://airightx.com/api/demo/402-feed")
print(res.status, res.quota_remaining, res.body)

# Load native tool schemas for OpenAI / Gemini / Anthropic function calling:
openai_tools = client.get_openai_tools()
gemini_tools = client.get_gemini_tools()
```
