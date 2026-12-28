import {
  BASE_USDC_ADDRESS,
  CANONICAL_URL,
  GITHUB_REPO_URL,
  HUB_URL,
  OPENAPIGUARD_GUIDES,
  PAYMENT_PORTAL,
  PAY_TO_ADDRESS,
  PRICING,
  SERVICE_ID,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "./config.js";
import {
  generateOpenApiFixtures,
  getSampleHardenPlan,
  getSampleOpenApiAudit,
} from "./openapiEngine.js";

function buildAccept(amountAtomic, description, resourceUrl) {
  return [
    {
      scheme: "exact",
      network: "eip155:8453",
      amount: String(amountAtomic),
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      maxTimeoutSeconds: 120,
      extra: {
        name: "USD Coin",
        version: "2",
        resource: resourceUrl,
        description,
      },
    },
  ];
}

export function buildX402Catalog(baseUrl = CANONICAL_URL) {
  const endpoints = [
    {
      method: "POST",
      url: `${baseUrl}/api/openapi/audit-spec`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Deterministic OpenAPI 3.0/3.1 & Swagger firewall: catches SSRF servers, query API keys, unauthenticated POST/DELETE, missing operationId, unbounded objects, broken $refs & x402 schema gaps ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.auditSpecAtomic,
        "OpenAPI spec security & AI-agent readiness audit ($0.002 Base USDC)",
        `${baseUrl}/api/openapi/audit-spec`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/openapi/audit-url`,
      pricing: "$0.003 USDC (Base)",
      description:
        "SSRF-safe live HTTPS OpenAPI/Swagger URL firewall: fetches public openapi.json with DNS-rebinding & private-IP blocks and runs 12 deterministic AI-agent & OWASP checks ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.auditUrlAtomic,
        "Live HTTPS OpenAPI URL security & x402 audit ($0.003 Base USDC)",
        `${baseUrl}/api/openapi/audit-url`
      ),
    },
    {
      method: "POST",
      url: `${baseUrl}/api/openapi/harden-spec`,
      pricing: "$0.003 USDC (Base)",
      description:
        "Audit OpenAPI/Swagger spec and emit a hardened OpenAPI 3.1.0 JSON with HTTPS servers, BearerAuth, unique operationIds, additionalProperties: false, and 402/429 responses ($0.003 Base USDC)",
      accepts: buildAccept(
        PRICING.hardenSpecAtomic,
        "OpenAPI 3.1.0 deterministic auto-hardening plan ($0.003 Base USDC)",
        `${baseUrl}/api/openapi/harden-spec`
      ),
    },
    {
      method: "GET",
      url: `${baseUrl}/api/openapi/fixtures`,
      pricing: "$0.002 USDC (Base)",
      description:
        "Generate 5 calibrated OpenAPI 3.0/3.1, Swagger 2.0 & x402 AI-agent security chaos fixtures ($0.002 Base USDC)",
      accepts: buildAccept(
        PRICING.fixturesAtomic,
        "Calibrated OpenAPI & AI-agent security chaos fixtures ($0.002 Base USDC)",
        `${baseUrl}/api/openapi/fixtures`
      ),
    },
  ];

  return {
    version: "x402/2",
    x402Version: 2,
    service: `${SERVICE_NAME} — Deterministic OpenAPI 3.1, x402 Schema & OWASP API Firewall`,
    payTo: PAY_TO_ADDRESS,
    network: "eip155:8453",
    sampleUrl: `${baseUrl}/api/sample/spec`,
    resources: endpoints.map((e) => e.url),
    accepts: endpoints[0].accepts,
    endpoints,
    discovery: {
      mcp: `${baseUrl}/mcp`,
      mcpManifest: `${baseUrl}/.well-known/mcp.json`,
      openapi: `${baseUrl}/openapi.json`,
      llms: `${baseUrl}/llms.txt`,
    },
    hub: HUB_URL,
  };
}

export function buildMcpManifest(baseUrl = CANONICAL_URL) {
  return {
    name: SERVICE_ID,
    displayName: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "OpenAPI 3.0/3.1 & Swagger AI-agent readiness, x402 Bazaar schema & OWASP API security firewall via x402 ($0.002), Streamable HTTP MCP & zero-network CLI.",
    url: baseUrl,
    remotes: [{ type: "streamable-http", url: `${baseUrl}/mcp` }],
    x402: {
      network: "eip155:8453",
      asset: BASE_USDC_ADDRESS,
      payTo: PAY_TO_ADDRESS,
      endpoints: [
        { path: "/api/openapi/audit-spec", method: "POST", priceUsd: "0.002", amountAtomic: PRICING.auditSpecAtomic },
        { path: "/api/openapi/audit-url", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.auditUrlAtomic },
        { path: "/api/openapi/harden-spec", method: "POST", priceUsd: "0.003", amountAtomic: PRICING.hardenSpecAtomic },
        { path: "/api/openapi/fixtures", method: "GET", priceUsd: "0.002", amountAtomic: PRICING.fixturesAtomic },
      ],
    },
    repository: GITHUB_REPO_URL,
  };
}

export function buildOpenApiSpec(baseUrl = CANONICAL_URL) {
  const sampleSpec = getSampleOpenApiAudit("oa_ssrf_query_auth_leak");
  const sampleHarden = getSampleHardenPlan("oa_ssrf_query_auth_leak");
  const sampleFixtures = generateOpenApiFixtures({ scenario: "all" });

  return {
    openapi: "3.1.0",
    info: {
      title: SERVICE_NAME,
      version: SERVICE_VERSION,
      description:
        "Deterministic OpenAPI 3.0/3.1 & Swagger AI-agent readiness, x402 schema & OWASP API security firewall via x402 ($0.002) & MCP.",
      contact: { name: "Psyverse", url: PAYMENT_PORTAL },
      "x-guidance": `1. Test FREE /api/health, /api/sample/spec, /api/sample/harden, /api/sample/fixtures, or /mcp first. 2. Paid x402 routes require EIP-3009 Base USDC to ${PAY_TO_ADDRESS} via PAYMENT-SIGNATURE ($0.002-$0.003). 3. Self-host the $19 OpenAPIGuard Hardening Kit via POST /api/verify-tx.`,
    },
    servers: [{ url: baseUrl }],
    paths: {
      "/api/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and endpoint pricing",
          security: [],
          responses: { "200": { description: "Healthy service status JSON" } },
        },
      },
      "/api/sample/spec": {
        get: {
          operationId: "getSampleOpenApiAudit",
          summary: "Calibrated offline OpenAPI security & AI-agent audit sample",
          security: [],
          responses: {
            "200": { description: "Sample OpenAPI audit JSON", content: { "application/json": { example: sampleSpec } } },
          },
        },
      },
      "/api/sample/harden": {
        get: {
          operationId: "getSampleHardenPlan",
          summary: "Calibrated OpenAPI 3.1.0 auto-hardened spec sample",
          security: [],
          responses: {
            "200": { description: "Sample hardened OpenAPI JSON", content: { "application/json": { example: sampleHarden } } },
          },
        },
      },
      "/api/sample/fixtures": {
        get: {
          operationId: "getSampleFixtures",
          summary: "5 calibrated OpenAPI & AI-agent chaos fixtures",
          security: [],
          responses: {
            "200": { description: "Sample OpenAPI fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
          },
        },
      },
      "/api/openapi/audit-spec": {
        post: {
          operationId: "auditOpenApiSpec",
          summary: "Paid x402 endpoint ($0.002 Base USDC) to audit OpenAPI/Swagger JSON",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    spec: { type: "object", description: "Parsed OpenAPI/Swagger JSON object" },
                    content: { type: "string", description: "Raw OpenAPI JSON string" },
                    repo: { type: "string", description: "Optional public GitHub owner/repo" },
                    filename: { type: "string", default: "openapi.json" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: '{"openapi":"3.1.0","info":{"title":"Demo","version":"1.0"},"servers":[{"url":"http://127.0.0.1:3000"}],"paths":{"/pay":{"post":{"responses":{"200":{"description":"ok"}}}}}}',
                  filename: "openapi.json",
                },
              },
            },
          },
          responses: {
            "200": { description: "OpenAPI audit JSON", content: { "application/json": { example: sampleSpec } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/openapi/audit-url": {
        post: {
          operationId: "auditOpenApiUrl",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to audit a live public HTTPS openapi.json URL",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    url: { type: "string", format: "uri", description: "Public HTTPS OpenAPI JSON URL" },
                    sample: { type: "boolean" },
                  },
                },
                example: { url: "https://openapiguard.psyverse.fun/openapi.json" },
              },
            },
          },
          responses: {
            "200": { description: "Live URL OpenAPI audit JSON", content: { "application/json": { example: sampleSpec } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/openapi/harden-spec": {
        post: {
          operationId: "hardenOpenApiSpec",
          summary: "Paid x402 endpoint ($0.003 Base USDC) to patch an OpenAPI spec to strict 3.1.0",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.003", currency: "USD" },
          },
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    spec: { type: "object" },
                    content: { type: "string" },
                    filename: { type: "string", default: "openapi.json" },
                    sample: { type: "boolean" },
                  },
                },
                example: {
                  content: '{"openapi":"3.0.3","info":{"title":"Demo","version":"1.0"},"servers":[{"url":"http://api.example.com"}],"paths":{"/run":{"post":{"responses":{"200":{"description":"ok"}}}}}}',
                },
              },
            },
          },
          responses: {
            "200": { description: "Hardened OpenAPI 3.1.0 JSON", content: { "application/json": { example: sampleHarden } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
      "/api/openapi/fixtures": {
        get: {
          operationId: "getOpenApiFixtures",
          summary: "Paid x402 endpoint ($0.002 Base USDC) returning 5 OpenAPI & AI-agent chaos fixtures",
          "x-payment-info": {
            protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }],
            price: { mode: "fixed", amount: "0.002", currency: "USD" },
          },
          parameters: [{ name: "scenario", in: "query", required: false, schema: { type: "string", default: "all" } }],
          responses: {
            "200": { description: "OpenAPI chaos fixtures JSON", content: { "application/json": { example: sampleFixtures } } },
            "402": { description: "Payment Required (x402 Base USDC)" },
          },
        },
      },
    },
  };
}

export function buildLlmsTxt(baseUrl = CANONICAL_URL) {
  return [
    `# ${SERVICE_NAME}`,
    "",
    `> Deterministic sub-5ms OpenAPI 3.0/3.1 & Swagger AI-Agent Readiness, x402 Schema & OWASP API Security Firewall via Base USDC x402 ($0.002-$0.003), Remote/Stdio MCP, and $19 self-hosted MIT kit.`,
    "",
    "## Free Discovery & Preview Endpoints",
    `- Health & pricing: ${baseUrl}/api/health`,
    `- Sample OpenAPI audit: ${baseUrl}/api/sample/spec`,
    `- Sample Harden plan: ${baseUrl}/api/sample/harden`,
    `- Sample Fixtures: ${baseUrl}/api/sample/fixtures`,
    `- OpenAPI 3.1: ${baseUrl}/openapi.json`,
    `- x402 Catalog: ${baseUrl}/.well-known/x402.json`,
    `- MCP Streamable HTTP: ${baseUrl}/mcp`,
    "",
    "## Paid x402 Endpoints (Base Mainnet USDC)",
    `- POST ${baseUrl}/api/openapi/audit-spec ($0.002 USDC)`,
    `- POST ${baseUrl}/api/openapi/audit-url ($0.003 USDC)`,
    `- POST ${baseUrl}/api/openapi/harden-spec ($0.003 USDC)`,
    `- GET ${baseUrl}/api/openapi/fixtures ($0.002 USDC)`,
    "",
    "## Guides",
    ...OPENAPIGUARD_GUIDES.map((g) => `- ${g.title}: ${baseUrl}/guides/${g.slug}`),
    "",
    "## Self-Hosted Kit & Bundle",
    `- $19 OpenAPIGuard Hardening Kit (6 zero-dep files): ${baseUrl}/#kit`,
    `- Sovereign AI All-88-Kit Bundle ($59): ${HUB_URL}`,
    `- Unified Payment Portal: ${PAYMENT_PORTAL}`,
  ].join("\n");
}
