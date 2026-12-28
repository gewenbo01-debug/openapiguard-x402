import { CANONICAL_URL, PRICING, SERVICE_ID, SERVICE_NAME, SERVICE_VERSION } from "./config.js";
import {
  auditLiveOpenApiUrl,
  auditOpenApiSpec,
  getSampleHardenPlan,
  getSampleOpenApiAudit,
  hardenOpenApiSpec,
  validateOpenApiInput,
} from "./openapiEngine.js";
import { buildPaymentRequiredBody, extractPaymentHeader, verifyAndSettleX402 } from "./x402.js";

const TOOL_LIST = [
  {
    name: "audit_openapi_spec",
    description:
      "Deterministic pre-deploy OpenAPI 3.0/3.1 & Swagger firewall: catches SSRF server URLs, query-string API keys, unauthenticated POST/DELETE routes, missing operationId, unbounded objects, broken $refs & x402 schema gaps.",
    annotations: {
      title: "OpenAPI & AI-Agent Readiness Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        spec: { type: "object", description: "Parsed OpenAPI or Swagger JSON object" },
        content: { type: "string", maxLength: 524288, description: "Raw OpenAPI JSON string" },
        filename: { type: "string", description: "Optional path label (default openapi.json)" },
        sample: { type: "boolean", description: "Return calibrated SSRF + query auth leak sample audit" },
      },
    },
  },
  {
    name: "audit_live_openapi_url",
    description:
      "SSRF-safe live HTTPS OpenAPI/Swagger URL firewall: fetches a public openapi.json (blocking private/loopback IPs and redirects) and scores AI-agent readiness, x402 compliance, and OWASP API security.",
    annotations: {
      title: "Live HTTPS OpenAPI URL Firewall",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        url: { type: "string", format: "uri", description: "Public https:// OpenAPI/Swagger JSON URL" },
        sample: { type: "boolean", description: "Return calibrated sample audit instead of fetching a URL" },
      },
    },
  },
  {
    name: "harden_openapi_spec",
    description:
      "Audit OpenAPI/Swagger JSON and emit a hardened OpenAPI 3.1.0 specification with HTTPS servers, BearerAuth, unique operationIds, additionalProperties: false, and 402/429 responses.",
    annotations: {
      title: "OpenAPI 3.1.0 Auto-Hardener",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        spec: { type: "object", description: "Parsed OpenAPI or Swagger JSON object" },
        content: { type: "string", maxLength: 524288, description: "Raw OpenAPI JSON string" },
        filename: { type: "string", description: "Optional path label (default openapi.json)" },
        sample: { type: "boolean", description: "Return calibrated OpenAPI 3.1.0 hardening plan sample" },
      },
    },
  },
  {
    name: "get_openapiguard_health",
    description: "Check OpenAPIGuard x402 service health, Base USDC treasury address, and deterministic rule engine status.",
    annotations: {
      title: "OpenAPIGuard Service Health",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {},
    },
  },
];

export const MCP_TOOLS = TOOL_LIST;

function jsonRpcResult(id, result) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function jsonRpcError(id, code, message) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

async function runWithOptionalX402({ headers, baseUrl, pathname, amountAtomic, description, runner }) {
  const paymentPayload = extractPaymentHeader(headers);
  if (paymentPayload) {
    const resourceUrl = `${baseUrl}${pathname}`;
    const settled = await verifyAndSettleX402({ paymentPayload, amountAtomic, resourceUrl, description });
    if (!settled.ok) {
      return {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(buildPaymentRequiredBody({ amountAtomic, resourceUrl, description })) }],
      };
    }
  }
  const out = await runner();
  return { content: [{ type: "text", text: JSON.stringify(out, null, 2) }] };
}

export async function handleMcpRequest(rpc, { baseUrl = CANONICAL_URL, headers = {} } = {}) {
  if (!rpc || typeof rpc !== "object") return jsonRpcError(null, -32600, "Invalid JSON-RPC request");
  const { id, method, params } = rpc;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return jsonRpcResult(id, {
      protocolVersion: "2024-11-05",
      capabilities: { tools: {} },
      serverInfo: { name: SERVICE_ID, title: SERVICE_NAME, version: SERVICE_VERSION },
    });
  }

  if (method === "ping") {
    return jsonRpcResult(id, {});
  }

  if (method === "tools/list") {
    return jsonRpcResult(id, { tools: TOOL_LIST });
  }

  if (method === "tools/call") {
    const name = params?.name;
    const args = params?.arguments || {};

    if (name === "get_openapiguard_health") {
      return jsonRpcResult(id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                ok: true,
                service: SERVICE_ID,
                version: SERVICE_VERSION,
                canonicalUrl: CANONICAL_URL,
                tools: TOOL_LIST.length,
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (name === "audit_openapi_spec") {
      if (!args.sample && !args.spec && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'spec' object, 'content' JSON string, or set sample: true" }],
        });
      }
      if (args.spec || args.content) {
        const err = validateOpenApiInput(args);
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/openapi/audit-spec",
        amountAtomic: PRICING.auditSpecAtomic,
        description: "OpenAPI spec security & AI-agent readiness audit ($0.002 Base USDC)",
        runner: async () =>
          args.sample || (!args.spec && !args.content)
            ? getSampleOpenApiAudit("oa_ssrf_query_auth_leak")
            : auditOpenApiSpec({ spec: args.spec, content: args.content, filename: args.filename || "openapi.json" }),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "audit_live_openapi_url") {
      if (!args.sample && !args.url) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide public https:// 'url' or set sample: true" }],
        });
      }
      if (args.url) {
        const err = validateOpenApiInput({ url: args.url });
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/openapi/audit-url",
        amountAtomic: PRICING.auditUrlAtomic,
        description: "Live HTTPS OpenAPI URL security & x402 audit ($0.003 Base USDC)",
        runner: async () =>
          args.sample || !args.url ? getSampleOpenApiAudit("oa_ssrf_query_auth_leak") : await auditLiveOpenApiUrl(args.url),
      });
      return jsonRpcResult(id, res);
    }

    if (name === "harden_openapi_spec") {
      if (!args.sample && !args.spec && !args.content) {
        return jsonRpcResult(id, {
          isError: true,
          content: [{ type: "text", text: "Provide 'spec' object, 'content' JSON string, or set sample: true" }],
        });
      }
      if (args.spec || args.content) {
        const err = validateOpenApiInput(args);
        if (err) return jsonRpcResult(id, { isError: true, content: [{ type: "text", text: err }] });
      }
      const res = await runWithOptionalX402({
        headers,
        baseUrl,
        pathname: "/api/openapi/harden-spec",
        amountAtomic: PRICING.hardenSpecAtomic,
        description: "OpenAPI 3.1.0 deterministic auto-hardening plan ($0.003 Base USDC)",
        runner: async () =>
          args.sample || (!args.spec && !args.content)
            ? getSampleHardenPlan("oa_ssrf_query_auth_leak")
            : hardenOpenApiSpec({ spec: args.spec, content: args.content, filename: args.filename || "openapi.json" }),
      });
      return jsonRpcResult(id, res);
    }

    return jsonRpcError(id, -32601, `Unknown tool: ${name}`);
  }

  return jsonRpcError(id, -32601, `Unsupported method: ${method}`);
}
