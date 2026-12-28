export const PORT = Number(process.env.PORT || 3000);
export const SERVICE_ID = "io.github.gewenbo01-debug/openapiguard-x402";
export const SERVICE_NAME = "OpenAPIGuard x402";
export const SERVICE_VERSION = "1.0.0";
export const CANONICAL_URL = "https://openapiguard.psyverse.fun";
export const HUB_URL = "https://sovereign-ai.psyverse.fun";
export const PAYMENT_PORTAL = "https://psyverse.fun/payment";
export const PAYPAL_URL = "https://paypal.me/gewenbo888/19";
export const GITHUB_REPO_URL = "https://github.com/gewenbo01-debug/openapiguard-x402";
export const GLAMA_CONNECTOR_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/openapiguard-x402";
export const GLAMA_BADGE_URL = "https://glama.ai/mcp/connectors/io.github.gewenbo01-debug/openapiguard-x402/badge.svg";

export const PAY_TO_ADDRESS = "0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C";
export const BASE_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const FACILITATOR_URL = process.env.X402_FACILITATOR_URL || "https://facilitator.payai.network";

export const LICENSE_SIGNING_SECRET =
  process.env.LICENSE_SIGNING_SECRET || "openapiguard-x402-v1-hmac-signing-key-gewenbo";

export const PRICING = {
  auditSpecUsd: 0.002,
  auditSpecAtomic: "2000",
  auditUrlUsd: 0.003,
  auditUrlAtomic: "3000",
  hardenSpecUsd: 0.003,
  hardenSpecAtomic: "3000",
  fixturesUsd: 0.002,
  fixturesAtomic: "2000",
  kitUsd: 19,
};

export const EVM_PAYMENT_CHAINS = {
  base: {
    id: "base",
    chainId: 8453,
    name: "Base Mainnet",
    rpc: process.env.BASE_RPC_URL || "https://base-rpc.publicnode.com",
    tokens: { USDC: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    decimals: 6,
    explorer: "https://basescan.org/tx/",
  },
  arbitrum: {
    id: "arbitrum",
    chainId: 42161,
    name: "Arbitrum One",
    rpc: process.env.ARBITRUM_RPC_URL || "https://arbitrum-one-rpc.publicnode.com",
    tokens: {
      USDC: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
      USDT: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
    },
    decimals: 6,
    explorer: "https://arbiscan.io/tx/",
  },
  polygon: {
    id: "polygon",
    chainId: 137,
    name: "Polygon PoS",
    rpc: process.env.POLYGON_RPC_URL || "https://polygon-bor-rpc.publicnode.com",
    tokens: {
      USDC: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359",
      USDT: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F",
    },
    decimals: 6,
    explorer: "https://polygonscan.com/tx/",
  },
  ethereum: {
    id: "ethereum",
    chainId: 1,
    name: "Ethereum Mainnet",
    rpc: process.env.ETH_RPC_URL || "https://ethereum-rpc.publicnode.com",
    tokens: {
      USDC: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      USDT: "0xdAC17F958D2ee523a2206206994597C13D831ec7",
    },
    decimals: 6,
    explorer: "https://etherscan.io/tx/",
  },
  optimism: {
    id: "optimism",
    chainId: 10,
    name: "Optimism",
    rpc: process.env.OPTIMISM_RPC_URL || "https://mainnet.optimism.io",
    tokens: {
      USDC: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85",
      USDT: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58",
    },
    decimals: 6,
    explorer: "https://optimistic.etherscan.io/tx/",
  },
};

export const SAMPLE_SCENARIOS = [
  { mode: "spec", scenario: "oa_ssrf_query_auth_leak", label: "HTTP/SSRF Server + Query API Key + Unauthenticated POST (BLOCK)" },
  { mode: "spec", scenario: "oa_agent_broken_spec", label: "Missing operationId + Unbounded Object + Broken $ref (BLOCK)" },
  { mode: "spec", scenario: "oa_x402_missing_schema", label: "Missing 402/429 & Sample Example + Exposed Password Field (BLOCK)" },
  { mode: "spec", scenario: "oa_token_bloat_spec", label: "Swagger 2.0 + 24 Operations >4,000 LLM Token Bloat (ASK_HUMAN)" },
  { mode: "spec", scenario: "oa_hardened_baseline", label: "Hardened OpenAPI 3.1.0 + x402 + Strict Agent Schema (ALLOW)" },
  { mode: "harden", scenario: "oa_ssrf_query_auth_leak", label: "Auto-Harden Vulnerable Spec to Strict OpenAPI 3.1.0" },
  { mode: "fixtures", scenario: "all", label: "Generate All 5 OpenAPI & AI-Agent Chaos Fixtures" },
];

export const OPENAPIGUARD_GUIDES = [
  {
    slug: "openapi-ai-agent-readiness",
    title: "Fix the 7 OpenAPI Schema Bugs That Break GPT Actions, MCP & LangChain Tool Calls",
    description:
      "Deterministic OpenAPI 3.0/3.1 linter catching missing operationId, unbounded object schemas, missing descriptions, and broken $ref pointers before AI agents fail.",
    summary:
      "AI agent frameworks convert your OpenAPI paths directly into LLM function schemas; missing operationIds, unbounded objects without additionalProperties: false, and missing parameter descriptions cause silent tool-calling failures.",
    competitor: "Generic Swagger syntax validators",
    competitorRule:
      "Syntax validators only check YAML/JSON parsing while ignoring LLM context token bloat, missing operationIds, and ambiguous object schemas that derail AI tool selection.",
    pitfalls: [
      "Omitting operationId forces LLM runtimes to synthesize brittle hash names, breaking tool invocation routing.",
      "Leaving additionalProperties unset on object schemas lets models hallucinate extra unvalidated payload keys.",
      "Exposing >20 operations or >4,000 schema tokens in one spec wastes context budget and drops tool precision.",
    ],
    rows: [
      ["Audit Latency", "< 5ms deterministic AST + pointer check", "Manual Postman/Swagger inspection"],
      ["AI-Agent Readiness", "operationId, additionalProperties, tokens, $ref", "Basic OpenAPI syntax only"],
      ["Pricing", "$0.002 Base USDC per API call or $19 MIT kit", "$250+/mo API governance suites"],
    ],
    faqs: [
      {
        q: "Why does every OpenAPI operation need a unique operationId for AI agents?",
        a: "GPT Actions, MCP adapters, and LangChain OpenAPI toolkits map operationId directly to the function name the model invokes; missing or duplicate IDs cause routing errors or dropped endpoints.",
      },
      {
        q: "Why should OpenAPI object schemas set additionalProperties: false?",
        a: "Strict JSON Schema mode in OpenAI, Anthropic, and Bazaar directories requires explicit property bounds so agents cannot hallucinate arbitrary keys.",
      },
      {
        q: "Does OpenAPIGuard detect broken or circular $ref pointers?",
        a: "Yes. Rule OA-011 traverses internal #/components/schemas/$ref targets to flag dangling references and recursive reference loops before deployment.",
      },
      {
        q: "Can OpenAPIGuard auto-patch a broken OpenAPI spec?",
        a: "Yes. Call POST /api/openapi/harden-spec or run openapiguard-x402 --harden openapi.json to emit a strict OpenAPI 3.1.0 spec.",
      },
      {
        q: "Does OpenAPIGuard retain my proprietary API schemas?",
        a: "No. Every audit runs in stateless memory in under 5ms with zero database storage or external LLM calls.",
      },
    ],
  },
  {
    slug: "x402-bazaar-402-schema-checklist",
    title: "Pass x402 Bazaar, PayAPI Market & AgentTools Schema Verification on the First Try",
    description:
      "Ensure your OpenAPI 3.1 spec declares 402 Payment Required responses, x-payment-info metadata, and concrete sample examples so automated buyers settle USDC.",
    summary:
      "Missing example payloads and undeclared 402/429 responses account for over 18% of automated x402 directory verification failures; deterministic preflight checks eliminate trial-and-error rejections.",
    competitor: "Manual curl probing after directory rejection",
    competitorRule:
      "Waiting hours for marketplace crawlers to fail on missing sample_input or undeclared 402 schemas costs real listing velocity and Base USDC settlement.",
    pitfalls: [
      "Paid routes lacking concrete example or default inputs fail automated test probes from PayAPI Market and AgentTools.",
      "Omitting 402 and 429 response entries hides payment and rate-limit contracts from autonomous agent SDKs.",
      "Missing x-guidance in info hides free preview routes, causing agents to abort before discovering sample endpoints.",
    ],
    rows: [
      ["x402 Schema Coverage", "402/429 responses, x-payment-info, examples", "Not checked by generic linters"],
      ["Live URL Probe", "SSRF-safe HTTPS openapi.json audit ($0.003)", "Manual curl + jq inspection"],
      ["CI Integration", "Zero-dep Node CLI & GitHub Action", "Proprietary SaaS lock-in"],
    ],
    faqs: [
      {
        q: "Why do x402 agent directories require concrete example inputs in OpenAPI?",
        a: "Automated verification runners construct probe calls directly from schema example fields; without valid sample inputs, paid endpoints fail validation.",
      },
      {
        q: "What should be inside OpenAPI info.x-guidance?",
        a: "Concise instructions telling AI agents which free preview endpoints to call first and which Base USDC paid routes require PAYMENT-SIGNATURE headers.",
      },
      {
        q: "Can OpenAPIGuard audit a live deployed openapi.json URL?",
        a: "Yes. POST /api/openapi/audit-url validates any public HTTPS OpenAPI URL with strict private-IP and DNS-rebinding SSRF guards.",
      },
      {
        q: "How much does a live URL OpenAPI audit cost via x402?",
        a: "POST /api/openapi/audit-url costs $0.003 Base USDC with no accounts or API keys; local CLI and web previews are free.",
      },
      {
        q: "Is OpenAPIGuard listed on the Official MCP Registry?",
        a: "Yes. Connect to https://openapiguard.psyverse.fun/mcp or run npx -y github:gewenbo01-debug/openapiguard-x402 --stdio.",
      },
    ],
  },
  {
    slug: "owasp-api-security-openapi-audit",
    title: "Block OWASP API Top 10 Leaks Hidden Inside Your OpenAPI & Swagger Specs",
    description:
      "Catch plaintext HTTP servers, SSRF internal IP targets, query-string API keys, unauthenticated mutating routes, and exposed password/secret fields in <5ms.",
    summary:
      "OpenAPI specs published to public portals routinely leak staging http:// internal IPs, expose API keys in query parameters, or leave POST/DELETE routes without securitySchemes.",
    competitor: "Post-deploy DAST scanning",
    competitorRule:
      "Runtime DAST tools scan live production servers only after insecure query-string auth or internal SSRF URLs have already been indexed.",
    pitfalls: [
      "Publishing servers[].url with http://127.0.0.1 or 169.254.169.254 exposes internal topology and tricks agent callers into SSRF failures.",
      "Passing api_key or token via in: query leaks credentials into browser history, CDN logs, and Referer headers.",
      "Leaving POST/PUT/DELETE operations without security declarations ships unauthenticated state mutations.",
    ],
    rows: [
      ["OWASP API Checks", "TLS servers, SSRF IPs, query auth, mutating auth, writeOnly PII", "Syntax-only checks"],
      ["Latency", "< 5ms deterministic scan", "10+ min DAST crawl"],
      ["Auto-Remediation", "One-click OpenAPI 3.1 hardened JSON", "Manual spec editing"],
    ],
    faqs: [
      {
        q: "Why is passing an API key in an OpenAPI query parameter insecure?",
        a: "Query parameters are logged in plaintext across Nginx access logs, proxies, analytics tools, and browser histories; use Bearer Authorization or custom header securitySchemes.",
      },
      {
        q: "Why should password or secret fields set writeOnly: true in OpenAPI?",
        a: "Marking credential properties writeOnly: true signals code generators and response serializers never to echo secrets back in GET responses.",
      },
      {
        q: "How does OpenAPIGuard detect SSRF server URLs?",
        a: "Rule OA-001 flags localhost, 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.169.254, and plaintext http:// URLs in servers.",
      },
      {
        q: "What happens if a POST or DELETE route has no security scheme?",
        a: "Rule OA-003 flags unauthenticated mutating endpoints unless explicitly opted out as public webhooks with signature headers.",
      },
      {
        q: "Can teams run OpenAPIGuard in GitHub Actions?",
        a: "Yes. The $19 MIT kit includes a drop-in GitHub Actions workflow and Claude Code PreToolUse hook.",
      },
    ],
  },
  {
    slug: "llm-tool-schema-token-bloat",
    title: "Cut LLM Tool-Definition Token Bloat by 60%+ With OpenAPI Token Budgeting",
    description:
      "Measure exact LLM context tokens consumed by your OpenAPI spec and prune oversized descriptions and dead operations before hitting prompt limits.",
    summary:
      "Passing a 40-endpoint OpenAPI file straight into an agent context window burns 6,000+ input tokens on every turn and degrades tool selection accuracy.",
    competitor: "Blind full-spec injection into agent prompts",
    competitorRule:
      "Injecting unbudgeted Swagger files silently inflates monthly LLM inference bills by 3x-5x without warning developers.",
    pitfalls: [
      "Monolithic specs with 25+ routes overwhelm agent routers and inflate per-turn prompt costs.",
      "Verbose multi-paragraph schema descriptions repeat boilerplate across every operation.",
      "Legacy Swagger 2.0 specs force runtime converters to add extra wrapper tokens.",
    ],
    rows: [
      ["Token Estimator", "Instant char/4 + structural weight budget", "No visibility until billing"],
      ["Operation Cap Guard", "Flags >20 ops or >4,000 schema tokens", "Silent context truncation"],
      ["Upgrade Path", "Swagger 2.0 -> OpenAPI 3.1.0 normalizer", "Manual migration"],
    ],
    faqs: [
      {
        q: "How many tokens should an AI-agent OpenAPI spec consume?",
        a: "Keep single-agent tool specs under 20 operations and 4,000 tokens so frontier and fast models maintain high function-calling accuracy.",
      },
      {
        q: "Does OpenAPIGuard estimate token cost deterministically?",
        a: "Yes. Every audit reports estimatedTokens, operationCount, and schemaCount without making paid LLM API calls.",
      },
      {
        q: "How do I upgrade legacy Swagger 2.0 specs?",
        a: "OpenAPIGuard flags swagger: 2.0 specs (OA-012) and converts host/basePath/definitions into clean OpenAPI 3.1.0 servers and components.schemas.",
      },
      {
        q: "Can I pair OpenAPIGuard with TokenMargin Radar?",
        a: "Yes. Both tools are included in the $59 Sovereign AI Builder All-88-Kit Bundle at https://sovereign-ai.psyverse.fun.",
      },
      {
        q: "Does OpenAPIGuard work via npx without installing packages globally?",
        a: "Yes. Run npx -y github:gewenbo01-debug/openapiguard-x402 --audit openapi.json.",
      },
    ],
  },
  {
    slug: "claude-code-pretooluse-openapi-gate",
    title: "Enforce Deterministic OpenAPI & MCP Tool-Schema Gates in Claude Code & CI",
    description:
      "Zero-dependency PreToolUse hook and GitHub Action blocking AI coding agents from committing broken $refs, unauthenticated POST routes, or HTTP servers.",
    summary:
      "Coding agents frequently update API routes without updating openapi.json or omit additionalProperties: false and 402/429 responses unless checked before write.",
    competitor: "Manual PR review on generated openapi.json diffs",
    competitorRule:
      "Human reviewers skim large generated JSON diffs and routinely miss unauthenticated endpoints or broken #/components/schemas refs.",
    pitfalls: [
      "Agents edit path handlers while leaving stale or dangling $ref schema names in openapi.json.",
      "Generated specs default to http://localhost:3000 in servers[], breaking production clients.",
      "Missing additionalProperties: false and examples fail automated directory onboarding.",
    ],
    rows: [
      ["Trigger Point", "PreToolUse (<5ms before write)", "Post-merge incident"],
      ["Zero Dependencies", "Pure Node.js >=20 & Python stdlib", "Heavy Java/Docker linters"],
      ["Bundle Value", "$19 kit or $59 All-88-Kit Bundle", "$1,872 separate tools"],
    ],
    faqs: [
      {
        q: "How does the Claude Code PreToolUse hook work for openapi.json?",
        a: "Whenever the agent edits openapi.json or swagger.json, the hook reads tool_input from stdin and blocks writes with critical security or broken $ref errors.",
      },
      {
        q: "Can it scan an entire repository in CI?",
        a: "Yes. Run npx -y github:gewenbo01-debug/openapiguard-x402 --scan-dir . to audit all OpenAPI/Swagger JSON files in your workspace.",
      },
      {
        q: "What files are inside the $19 OpenAPIGuard MIT Kit?",
        a: "6 zero-dependency files: Node.js & Python auditors, OpenAPI 3.1 auto-hardener, x402/Bazaar response template, Claude Code PreToolUse hook, and GitHub Actions workflow.",
      },
      {
        q: "How do I unlock the $19 kit with USDC or USDT?",
        a: "Send >= $19 USDC/USDT on Base, Arbitrum, Polygon, Ethereum, or Optimism to 0x240C74A953Fc04Fe8cD713c68b53e94d9b449F8C and paste the txHash on the page.",
      },
      {
        q: "Is OpenAPIGuard part of Sovereign AI Builder Hub?",
        a: "Yes. OpenAPIGuard is Kit #88 in the $59 Sovereign AI All-88-Kit Bundle ($1,872 total value).",
      },
    ],
  },
];
