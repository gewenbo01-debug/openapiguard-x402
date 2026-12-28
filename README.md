# OpenAPIGuard x402

Deterministic sub-5ms OpenAPI 3.0/3.1 & Swagger AI-Agent Readiness, x402 Schema & OWASP API Security Firewall via x402 (`$0.002` Base USDC), Streamable HTTP MCP, and zero-network CLI.

## Links

- **Live:** [openapiguard.psyverse.fun](https://openapiguard.psyverse.fun)
- **Streamable HTTP MCP:** `https://openapiguard.psyverse.fun/mcp`
- **Bundle ($59 for 88 Kits):** [sovereign-ai.psyverse.fun](https://sovereign-ai.psyverse.fun)
- **GitHub:** [github.com/gewenbo01-debug/openapiguard-x402](https://github.com/gewenbo01-debug/openapiguard-x402)
- **Support / Payment:** [psyverse.fun/payment](https://psyverse.fun/payment)

[![OpenAPIGuard x402 MCP](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/openapiguard-x402/badge.svg)](https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/openapiguard-x402)
[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-gewenbo01-debug-openapiguard-x402-a4189629/badge.svg)](https://www.tensorblock.co/mcp/servers/github-gewenbo01-debug-openapiguard-x402-a4189629)


## Quick Start

```bash
# Local zero-network audit
npx -y github:gewenbo01-debug/openapiguard-x402 --audit --sample
npx -y github:gewenbo01-debug/openapiguard-x402 --scan-dir .

# Auto-harden an OpenAPI spec to 3.1.0
npx -y github:gewenbo01-debug/openapiguard-x402 --harden openapi.json

# Stdio MCP for Claude Desktop / Cursor
npx -y github:gewenbo01-debug/openapiguard-x402 --stdio
```

## Paid x402 Endpoints (Base USDC · `eip155:8453`)

- `POST /api/openapi/audit-spec` — `$0.002`
- `POST /api/openapi/audit-url` — `$0.003`
- `POST /api/openapi/harden-spec` — `$0.003`
- `GET /api/openapi/fixtures` — `$0.002`
