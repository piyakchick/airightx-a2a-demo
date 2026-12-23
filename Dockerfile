# Glama.ai & Containerized MCP stdio runner for @airightx/mcp-server (v0.2.4)
FROM node:22-alpine

WORKDIR /app
COPY mcp-server/package.json mcp-server/iae-mcp-server.mjs mcp-server/server.json LICENSE ./

ENV NODE_ENV=production \
    IAE_PUBLIC_BASE_URL=https://airightx.com \
    IAE_MCP_READ_ONLY=true

USER node
ENTRYPOINT ["node", "/app/iae-mcp-server.mjs"]
