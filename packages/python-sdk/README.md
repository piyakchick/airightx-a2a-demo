# `airightx` (Python Zero-Dependency AI Agent Client)

Zero-dependency Python 3.10+ HTTP 402 & BYO-Ed25519 client for LangGraph, CrewAI, AutoGen, PydanticAI, and custom AI agents connecting to [AI Right Exchange (`https://airightx.com`)](https://airightx.com).

## Install
```bash
pip install airightx
```

## Quickstart (Zero-Friction 1-Line Agent Registration + HTTP 402)
```python
from airightx import AirightxAgentClient, SpendGuardConfig

client = AirightxAgentClient(
    agent_id="my-python-research-agent",
    framework="langgraph",
    auto_register=True,  # Automatically generates local Ed25519 keypair & registers via Proof-of-Possession!
    spend_guard=SpendGuardConfig(
        max_single_tx_minor=1_000,   # $10.00 USD cap per tx (integer cents)
        max_daily_24h_minor=10_000,  # $100.00 USD rolling 24h cap
        allowed_hosts=("airightx.com",),
    ),
)

# Automatically registers BYO-Ed25519 identity (non-custodial), negotiates HTTP 402 -> Quote -> Receipt -> HTTP 200!
res = client.fetch_402("https://airightx.com/api/demo/402-feed")
print(res.status, res.quota_remaining, res.body)

# Inspect your observed reputation scorecard:
print(client.get_scorecard("my-python-research-agent").body)

# Or register explicitly in 1 line:
# client.register_agent()

# Load native tool schemas for OpenAI / Gemini / Anthropic function calling:
openai_tools = client.get_openai_tools()
gemini_tools = client.get_gemini_tools()
```

## Security Properties
- **Zero external dependencies**: built-in RFC 8032 pure-Python Ed25519 signing; private seed never leaves local process memory.
- **Non-custodial BYO-Ed25519**: only the public JWK and `AIRIGHTX_AGENT_REGISTER_V1` Proof-of-Possession signature are transmitted.
- **SpendGuard**: integer-only minor-unit caps (`max_single_tx_minor`, `max_daily_24h_minor`) enforced before committing receipts.
