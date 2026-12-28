import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENGINE_SRC = fs.readFileSync(path.join(__dirname, "openapiEngine.js"), "utf8");

export function buildSampleKitFiles() {
  return [
    {
      name: "README.txt",
      content: [
        "OpenAPIGuard x402 Free Sample Kit",
        "Portal: https://openapiguard.psyverse.fun",
        "Full 6-file MIT OpenAPI & x402 Hardening Kit ($19 USDC/USDT or PayPal): https://openapiguard.psyverse.fun/#kit",
        "Bundle All 88 Kits ($59): https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
    {
      name: "hardened-openapi-3.1.json",
      content: JSON.stringify(
        {
          openapi: "3.1.0",
          info: {
            title: "Hardened Agent API",
            version: "1.0.0",
            "x-guidance": "Call GET /api/health free, then POST /api/audit with x402 PAYMENT-SIGNATURE.",
          },
          servers: [{ url: "https://api.example.com" }],
          components: {
            securitySchemes: { BearerAuth: { type: "http", scheme: "bearer", bearerFormat: "JWT" } },
            schemas: {
              AuditInput: {
                type: "object",
                additionalProperties: false,
                properties: { url: { type: "string", format: "uri", description: "Target HTTPS URL" } },
                required: ["url"],
              },
            },
          },
          paths: {
            "/api/health": {
              get: {
                operationId: "getHealth",
                description: "Check service liveness and pricing metadata.",
                security: [],
                responses: { "200": { description: "OK" } },
              },
            },
            "/api/audit": {
              post: {
                operationId: "runAudit",
                description: "Execute deterministic audit on target specification.",
                security: [{ BearerAuth: [] }],
                "x-payment-info": { protocols: [{ x402: { network: "eip155:8453", asset: "USDC" } }] },
                requestBody: {
                  required: true,
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/AuditInput" },
                      example: { url: "https://api.example.com/openapi.json" },
                    },
                  },
                },
                responses: {
                  "200": { description: "Audit complete" },
                  "402": { description: "Payment Required" },
                  "429": { description: "Too Many Requests" },
                },
              },
            },
          },
        },
        null,
        2
      ),
    },
  ];
}

export function buildOpenApiGuardKitFiles() {
  return [
    {
      name: "openapiguard-engine.mjs",
      content: ENGINE_SRC,
    },
    {
      name: "claude-openapi-pretooluse-hook.mjs",
      content: `#!/usr/bin/env node
// Wire into .claude/settings.json PreToolUse (Write|Edit) to block unsafe OpenAPI/Swagger writes
import path from "node:path";
import { auditOpenApiSpec } from "./openapiguard-engine.mjs";

let raw = "";
for await (const c of process.stdin) raw += c;
const payload = JSON.parse(raw || "{}");
const filePath = payload?.tool_input?.file_path || "";
const content = payload?.tool_input?.content || payload?.tool_input?.new_string || "";
const base = path.basename(filePath).toLowerCase();

if ((base.includes("openapi") || base.includes("swagger")) && base.endsWith(".json")) {
  const audit = auditOpenApiSpec({ content, filename: filePath });
  if (audit.verdict === "BLOCK") {
    console.error(JSON.stringify({ decision: "block", reason: \`OpenAPIGuard blocked \${filePath}: \${audit.findings.map((f) => f.ruleId + ":" + f.title).join("; ")}\` }));
    process.exit(2);
  }
}
`,
    },
    {
      name: "openapiguard-cli.mjs",
      content: `#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { auditOpenApiSpec } from "./openapiguard-engine.mjs";

const dir = process.argv[2] || ".";
let blocked = false;
for (const name of fs.readdirSync(dir)) {
  const low = name.toLowerCase();
  if (!low.endsWith(".json")) continue;
  const full = path.join(dir, name);
  const txt = fs.readFileSync(full, "utf8");
  if (!/"(?:openapi|swagger)"\\s*:/.test(txt)) continue;
  const res = auditOpenApiSpec({ content: txt, filename: full });
  console.log(JSON.stringify(res, null, 2));
  if (res.verdict === "BLOCK") blocked = true;
}
if (blocked) process.exit(1);
`,
    },
    {
      name: "github-workflow-openapiguard.yml",
      content: `name: OpenAPIGuard AI-Agent & OWASP API Firewall
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  openapiguard:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11 # v4.1.1
        with:
          persist-credentials: false
      - uses: actions/setup-node@60edb5dd545a775178f52524783378180af0d1f8 # v4.0.2
        with:
          node-version: 20
      - run: node ./openapiguard-cli.mjs .
`,
    },
    {
      name: "hardened-x402-openapi-3.1.json",
      content: buildSampleKitFiles()[1].content,
    },
    {
      name: "README.md",
      content: [
        "# OpenAPIGuard OpenAPI & x402 Hardening Kit v1.0 (MIT)",
        "",
        "Zero-dependency OpenAPI 3.0/3.1 & Swagger AI-agent readiness, x402 schema & OWASP API firewall + Claude Code PreToolUse hook.",
        "Portal: https://openapiguard.psyverse.fun",
        "Bundle: https://sovereign-ai.psyverse.fun",
      ].join("\n"),
    },
  ];
}
