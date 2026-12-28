import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  auditOpenApiSpec,
  generateOpenApiFixtures,
  getSampleOpenApiAudit,
  hardenOpenApiSpec,
  validateOpenApiInput,
} from "../src/openapiEngine.js";
import { routeRequest } from "../src/router.js";
import { buildZipBuffer, evaluateTransferReceipt, signKitToken, verifyKitToken } from "../src/txVerifier.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

// 1. Engine deterministic checks across all scenarios
const ssrfSpec = getSampleOpenApiAudit("oa_ssrf_query_auth_leak");
assert.equal(ssrfSpec.verdict, "BLOCK");
assert.ok(ssrfSpec.findings.some((f) => f.ruleId === "OA-001"));
assert.ok(ssrfSpec.findings.some((f) => f.ruleId === "OA-002"));
assert.ok(ssrfSpec.findings.some((f) => f.ruleId === "OA-003"));

const brokenAgentSpec = getSampleOpenApiAudit("oa_agent_broken_spec");
assert.equal(brokenAgentSpec.verdict, "BLOCK");
assert.ok(brokenAgentSpec.findings.some((f) => f.ruleId === "OA-004"));
assert.ok(brokenAgentSpec.findings.some((f) => f.ruleId === "OA-008"));
assert.ok(brokenAgentSpec.findings.some((f) => f.ruleId === "OA-011"));

const x402GapSpec = getSampleOpenApiAudit("oa_x402_missing_schema");
assert.equal(x402GapSpec.verdict, "BLOCK");
assert.ok(x402GapSpec.findings.some((f) => f.ruleId === "OA-005"));
assert.ok(x402GapSpec.findings.some((f) => f.ruleId === "OA-007"));
assert.ok(x402GapSpec.findings.some((f) => f.ruleId === "OA-009"));

const bloatSpec = getSampleOpenApiAudit("oa_token_bloat_spec");
assert.equal(bloatSpec.verdict, "ASK_HUMAN");
assert.ok(bloatSpec.findings.some((f) => f.ruleId === "OA-010"));
assert.ok(bloatSpec.findings.some((f) => f.ruleId === "OA-012"));

const cleanSpec = getSampleOpenApiAudit("oa_hardened_baseline");
assert.equal(cleanSpec.verdict, "ALLOW");
assert.equal(cleanSpec.riskScore, 0);
assert.equal(cleanSpec.readinessScore, 100);

const hardened = hardenOpenApiSpec({
  spec: {
    openapi: "3.0.3",
    info: { title: "Demo", version: "1.0.0" },
    servers: [{ url: "http://api.example.com" }],
    paths: {
      "/api/run": {
        post: {
          responses: { "200": { description: "OK" } },
        },
      },
    },
  },
});
assert.equal(hardened.hardenedSpec.openapi, "3.1.0");
assert.ok(hardened.hardenedSpec.servers[0].url.startsWith("https://"));
assert.ok(hardened.postAudit.readinessScore >= hardened.preAudit.readinessScore);

const fixtures = generateOpenApiFixtures({ scenario: "all" });
assert.equal(fixtures.fixturesCount, 5);

assert.ok(validateOpenApiInput({ url: "http://169.254.169.254/latest/meta-data" }));
assert.ok(validateOpenApiInput({ repo: "http://127.0.0.1/a/b" }));
assert.equal(validateOpenApiInput({ repo: "gewenbo01-debug/openapiguard-x402" }), null);

// 2. ZIP & HMAC & Multi-Chain ERC20 receipt check
const zipBuf = buildZipBuffer();
assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);
const tok = signKitToken({ txHash: "0x" + "d".repeat(64), chain: "base", symbol: "USDC", amountUsd: 19 });
assert.equal(verifyKitToken(tok).valid, true);
assert.equal(verifyKitToken(tok + "x").valid, false);

const arbReceipt = {
  status: "0x1",
  logs: [
    {
      address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9",
      topics: [
        "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
        "0x" + "0".repeat(64),
        "0x" + "0".repeat(24) + "240c74a953fc04fe8cd713c68b53e94d9b449f8c",
      ],
      data: "0x" + (19_000_000).toString(16),
    },
  ],
};
assert.equal(evaluateTransferReceipt({ receipt: arbReceipt, chainKey: "arbitrum" }).ok, true);

// 3. HTTP server & x402 / MCP integration checks
const server = http.createServer((req, res) => routeRequest(req, res));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const port = server.address().port;
const base = `http://127.0.0.1:${port}`;

try {
  for (const p of [
    "/",
    "/icon.svg",
    "/robots.txt",
    "/sitemap.xml",
    "/llms.txt",
    "/.well-known/x402.json",
    "/.well-known/mcp.json",
    "/openapi.json",
    "/api/health",
    "/api/sample/spec",
    "/api/sample/harden",
    "/api/sample/fixtures",
    "/api/kit-manifest",
    "/api/sample-kit",
    "/badge.svg",
    "/report",
    "/guides/openapi-ai-agent-readiness",
  ]) {
    const r = await fetch(`${base}${p}`);
    assert.equal(r.status, 200, `GET ${p} failed`);
    const hr = await fetch(`${base}${p}`, { method: "HEAD" });
    assert.equal(hr.status, 200, `HEAD ${p} failed`);
  }

  for (const p of [
    "/api/openapi/audit-spec",
    "/api/openapi/audit-url",
    "/api/openapi/harden-spec",
    "/api/openapi/fixtures",
  ]) {
    const r = await fetch(`${base}${p}`, { method: p.endsWith("fixtures") ? "GET" : "POST" });
    assert.equal(r.status, 402, `${p} expected 402`);
    const hdr = r.headers.get("payment-required");
    assert.ok(hdr && hdr.length <= 8192, `${p} PAYMENT-REQUIRED header missing or > 8KB (${hdr?.length})`);
  }

  const previewRes = await fetch(`${base}/api/preview`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      spec: {
        openapi: "3.1.0",
        info: { title: "Preview", version: "1.0" },
        servers: [{ url: "http://127.0.0.1:8080" }],
        paths: { "/x": { post: { responses: { "200": { description: "ok" } } } } },
      },
    }),
  }).then((r) => r.json());
  assert.equal(previewRes.verdict, "BLOCK");

  const mcpRes = await fetch(`${base}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  }).then((r) => r.json());
  assert.equal(mcpRes.result.tools.length, 4);
  for (const t of mcpRes.result.tools) {
    assert.equal(t.annotations.readOnlyHint, true);
    assert.equal(t.inputSchema.additionalProperties, false);
  }
} finally {
  server.close();
}

// 4. CLI stdio & sample smoke check
const cliRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--audit", "--sample"], { encoding: "utf8" });
assert.equal(cliRes.status, 0);
assert.equal(JSON.parse(cliRes.stdout).verdict, "BLOCK");

const stdioRes = spawnSync("node", [path.join(ROOT, "bin/cli.mjs"), "--stdio"], {
  input: JSON.stringify({ jsonrpc: "2.0", id: 7, method: "tools/list" }) + "\n",
  encoding: "utf8",
});
assert.equal(stdioRes.status, 0);
assert.equal(JSON.parse(stdioRes.stdout.trim()).result.tools.length, 4);

console.log("OpenAPIGuard x402 verification passed (all checks OK).");
