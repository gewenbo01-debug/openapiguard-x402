#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { handleMcpRequest } from "../src/mcp.js";
import {
  auditOpenApiSpec,
  generateOpenApiFixtures,
  getSampleHardenPlan,
  getSampleOpenApiAudit,
  hardenOpenApiSpec,
} from "../src/openapiEngine.js";

const args = process.argv.slice(2);

function getArg(flag, fallback = null) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && args[idx + 1] && !args[idx + 1].startsWith("--")) return args[idx + 1];
  return fallback;
}

if (args.includes("--stdio")) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const rpc = JSON.parse(trimmed);
      const reply = await handleMcpRequest(rpc);
      if (reply !== null) process.stdout.write(`${JSON.stringify(reply)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
} else if (args.includes("--audit")) {
  const target = getArg("--audit");
  const scenario = getArg("--scenario", "oa_ssrf_query_auth_leak");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleOpenApiAudit(scenario), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    const out = auditOpenApiSpec({ content: text, filename: target });
    console.log(JSON.stringify(out, null, 2));
    if (out.verdict === "BLOCK") process.exitCode = 1;
  }
} else if (args.includes("--scan-dir")) {
  const dir = getArg("--scan-dir", ".");
  if (!fs.existsSync(dir)) {
    console.error(JSON.stringify({ ok: false, error: `Directory not found: ${dir}` }));
    process.exit(1);
  }
  const results = [];
  for (const name of fs.readdirSync(dir)) {
    const low = name.toLowerCase();
    if (!low.endsWith(".json")) continue;
    const full = path.join(dir, name);
    if (!fs.statSync(full).isFile()) continue;
    const txt = fs.readFileSync(full, "utf8");
    if (!/"(?:openapi|swagger)"\s*:/.test(txt)) continue;
    results.push(auditOpenApiSpec({ content: txt, filename: full }));
  }
  console.log(JSON.stringify({ ok: true, dir, scanned: results.length, results }, null, 2));
  if (results.some((r) => r.verdict === "BLOCK")) process.exitCode = 1;
} else if (args.includes("--harden")) {
  const target = getArg("--harden");
  if (args.includes("--sample") || !target) {
    console.log(JSON.stringify(getSampleHardenPlan("oa_ssrf_query_auth_leak"), null, 2));
  } else {
    const text = fs.existsSync(target) ? fs.readFileSync(target, "utf8") : target;
    console.log(JSON.stringify(hardenOpenApiSpec({ content: text, filename: target }), null, 2));
  }
} else if (args.includes("--fixtures")) {
  console.log(JSON.stringify(generateOpenApiFixtures({ scenario: getArg("--fixtures", "all") }), null, 2));
} else {
  console.log(`OpenAPIGuard x402 CLI (https://openapiguard.psyverse.fun)
Usage:
  openapiguard-x402 --stdio
  openapiguard-x402 --audit <openapi.json>
  openapiguard-x402 --audit --sample [--scenario oa_ssrf_query_auth_leak]
  openapiguard-x402 --scan-dir .
  openapiguard-x402 --harden <openapi.json>
  openapiguard-x402 --fixtures [all|oa_ssrf_query_auth_leak|...]`);
}
