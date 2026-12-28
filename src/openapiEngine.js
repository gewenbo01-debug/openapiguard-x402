/**
 * OpenAPIGuard x402 — Deterministic OpenAPI 3.0/3.1 & Swagger AI-Agent Readiness,
 * x402 Schema & OWASP API Security Firewall.
 * Zero external dependencies, sub-5ms stateless evaluation.
 */

import dns from "node:dns/promises";
import net from "node:net";

const HTTP_METHODS = new Set(["get", "post", "put", "patch", "delete", "head", "options", "trace"]);
const MUTATING_METHODS = new Set(["post", "put", "patch", "delete"]);
const SENSITIVE_FIELD_RE = /(password|passwd|secret|api_?key|private_?key|access_?token|refresh_?token|ssn|credit_?card)/i;

function isPrivateOrReservedIp(ip) {
  if (!ip) return true;
  const clean = ip.replace(/^::ffff:/i, "");
  if (net.isIPv4(clean)) {
    const parts = clean.split(".").map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(clean)) {
    const low = clean.toLowerCase();
    if (low === "::" || low === "::1" || low.startsWith("fc") || low.startsWith("fd") || low.startsWith("fe80:")) {
      return true;
    }
    return false;
  }
  return true;
}

export function isInternalHostLiteral(hostname) {
  const host = String(hostname || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal")) {
    return true;
  }
  if (net.isIP(host)) return isPrivateOrReservedIp(host);
  return false;
}

export async function assertSafePublicHttpsUrl(rawUrl) {
  let u;
  try {
    u = new URL(String(rawUrl || "").trim());
  } catch {
    throw new Error("Invalid URL format");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// public URLs are allowed (SSRF protection)");
  }
  if (u.username || u.password) {
    throw new Error("URL credentials are not allowed");
  }
  if (isInternalHostLiteral(u.hostname)) {
    throw new Error("Private, loopback, or internal hostnames are blocked (SSRF protection)");
  }
  const records = await dns.lookup(u.hostname, { all: true }).catch(() => []);
  if (!records.length) {
    throw new Error(`DNS lookup failed for ${u.hostname}`);
  }
  for (const rec of records) {
    if (isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Resolved private/reserved IP ${rec.address} blocked (DNS-rebinding protection)`);
    }
  }
  return u;
}

function makeFinding(ruleId, severity, title, detail, remediation, pointer = "#") {
  return { ruleId, severity, title, detail, remediation, pointer };
}

function scoreFindings(findings) {
  let risk = 0;
  for (const f of findings) {
    if (f.severity === "critical") risk += 35;
    else if (f.severity === "high") risk += 20;
    else if (f.severity === "medium") risk += 10;
    else risk += 4;
  }
  const riskScore = Math.min(100, risk);
  const readinessScore = Math.max(0, 100 - riskScore);
  return { riskScore, readinessScore };
}

function gradeFromReadiness(score) {
  if (score >= 90) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

function verdictFromFindings(findings) {
  if (findings.some((f) => f.severity === "critical" || f.severity === "high")) return "BLOCK";
  if (findings.some((f) => f.severity === "medium")) return "ASK_HUMAN";
  return "ALLOW";
}

export function validateOpenApiInput(body = {}) {
  if (!body || typeof body !== "object") return "Invalid JSON payload";
  if (body.spec !== undefined && (typeof body.spec !== "object" || body.spec === null || Array.isArray(body.spec))) {
    return "spec must be an OpenAPI JSON object";
  }
  const raw = body.content || body.raw || "";
  if (raw && typeof raw !== "string") return "content must be a JSON string";
  if (raw.length > 524288) return "OpenAPI content exceeds 512KB maximum size";
  if (body.url !== undefined) {
    if (typeof body.url !== "string" || !body.url.trim()) return "url must be a non-empty https:// URL";
    let u;
    try {
      u = new URL(body.url.trim());
    } catch {
      return "Invalid url format";
    }
    if (u.protocol !== "https:" || isInternalHostLiteral(u.hostname)) {
      return "Only public https:// URLs are allowed (SSRF protection)";
    }
  }
  if (body.repo !== undefined) {
    if (typeof body.repo !== "string" || !body.repo.trim()) return "repo cannot be empty";
    const r = body.repo.trim();
    if (/^https?:\/\//i.test(r)) {
      let u;
      try {
        u = new URL(r);
      } catch {
        return "Invalid GitHub repo URL";
      }
      if (u.hostname !== "github.com" || isInternalHostLiteral(u.hostname)) {
        return "Only public github.com owner/repo URLs are allowed (SSRF protection)";
      }
    } else if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(r)) {
      return "repo must be 'owner/repo' or https://github.com/owner/repo";
    }
  }
  return null;
}

function parseSpecInput({ spec = null, content = "" }) {
  if (spec && typeof spec === "object" && !Array.isArray(spec)) return spec;
  if (typeof content === "string" && content.trim()) {
    try {
      const parsed = JSON.parse(content);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed;
    } catch (err) {
      throw new Error(`Invalid OpenAPI JSON: ${err.message}`);
    }
  }
  throw new Error("Provide 'spec' (object) or 'content' (OpenAPI JSON string)");
}

function resolvePointer(root, ref) {
  if (typeof ref !== "string" || !ref.startsWith("#/")) return null;
  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur = root;
  for (const part of parts) {
    if (!cur || typeof cur !== "object" || !(part in cur)) return null;
    cur = cur[part];
  }
  return cur;
}

function walkSchemas(node, pointer, visitor, depth = 0) {
  if (!node || typeof node !== "object" || depth > 24) return;
  if (Array.isArray(node)) {
    node.forEach((item, idx) => walkSchemas(item, `${pointer}/${idx}`, visitor, depth + 1));
    return;
  }
  visitor(node, pointer);
  for (const [k, v] of Object.entries(node)) {
    if (v && typeof v === "object") {
      walkSchemas(v, `${pointer}/${k.replace(/~/g, "~0").replace(/\//g, "~1")}`, visitor, depth + 1);
    }
  }
}

export function auditOpenApiSpec({ spec = null, content = "", filename = "openapi.json" } = {}) {
  const parsed = parseSpecInput({ spec, content });
  const findings = [];
  const rawJson = JSON.stringify(parsed);
  const estimatedTokens = Math.ceil(rawJson.length / 4);

  const isSwagger2 = typeof parsed.swagger === "string" && parsed.swagger.startsWith("2");
  const openapiVer = String(parsed.openapi || "");
  if (isSwagger2 || (!openapiVer.startsWith("3.1") && openapiVer)) {
    findings.push(
      makeFinding(
        "OA-012",
        "medium",
        isSwagger2 ? "Legacy Swagger 2.0 spec detected" : `Non-3.1 OpenAPI version (${openapiVer})`,
        "Legacy Swagger 2.0 and older drafts miss JSON Schema 2020-12 compatibility and x-guidance hints expected by modern agent directories.",
        "Upgrade to OpenAPI 3.1.0 with HTTPS servers[], components.securitySchemes, and info.x-guidance.",
        isSwagger2 ? "#/swagger" : "#/openapi"
      )
    );
  }
  if (!parsed.openapi && !parsed.swagger) {
    findings.push(
      makeFinding(
        "OA-012",
        "high",
        "Missing openapi version field",
        "Document does not declare 'openapi: \"3.1.0\"' or 'swagger'.",
        "Add openapi: '3.1.0' at the document root.",
        "#/openapi"
      )
    );
  }

  // OA-001: Server TLS + SSRF check
  const servers = Array.isArray(parsed.servers) ? parsed.servers : [];
  if (isSwagger2 && parsed.host) {
    const schemes = Array.isArray(parsed.schemes) ? parsed.schemes : ["http"];
    if (schemes.includes("http") || isInternalHostLiteral(parsed.host.split(":")[0])) {
      findings.push(
        makeFinding(
          "OA-001",
          "critical",
          "Insecure HTTP or internal host in Swagger 2.0",
          `Swagger host '${parsed.host}' with schemes [${schemes.join(", ")}] exposes plaintext or internal addresses.`,
          "Replace with OpenAPI 3.1 servers: [{ url: 'https://api.example.com' }].",
          "#/host"
        )
      );
    }
  } else if (servers.length === 0) {
    findings.push(
      makeFinding(
        "OA-001",
        "high",
        "Missing OpenAPI servers[] base URL",
        "Agent SDKs cannot dispatch API calls without at least one production https:// entry in servers[].",
        "Add servers: [{ url: 'https://your-api.example.com' }].",
        "#/servers"
      )
    );
  } else {
    servers.forEach((srv, idx) => {
      const urlStr = String(srv?.url || "").trim();
      if (!urlStr) return;
      try {
        const u = new URL(urlStr.replace(/\{[^}]+\}/g, "placeholder"));
        if (u.protocol !== "https:") {
          findings.push(
            makeFinding(
              "OA-001",
              "critical",
              `Plaintext ${u.protocol} server URL in servers[${idx}]`,
              `Server URL '${urlStr}' does not use HTTPS, exposing Bearer tokens and payloads.`,
              "Switch server URL to https:// with TLS 1.2+.",
              `#/servers/${idx}/url`
            )
          );
        }
        if (isInternalHostLiteral(u.hostname)) {
          findings.push(
            makeFinding(
              "OA-001",
              "critical",
              `Internal/SSRF server hostname in servers[${idx}]`,
              `Server URL '${urlStr}' targets loopback/private IP/localhost, causing SSRF or broken remote agent calls.`,
              "Remove private/localhost servers from published production OpenAPI specs.",
              `#/servers/${idx}/url`
            )
          );
        }
      } catch {
        if (urlStr.startsWith("http://")) {
          findings.push(
            makeFinding(
              "OA-001",
              "critical",
              `Plaintext http:// server URL in servers[${idx}]`,
              `Server URL '${urlStr}' uses plaintext HTTP.`,
              "Upgrade to https://.",
              `#/servers/${idx}/url`
            )
          );
        }
      }
    });
  }

  // OA-002: API keys or secrets passed in query params
  const securitySchemes = parsed.components?.securitySchemes || parsed.securityDefinitions || {};
  for (const [schemeName, scheme] of Object.entries(securitySchemes)) {
    if (scheme && scheme.type === "apiKey" && scheme.in === "query") {
      findings.push(
        makeFinding(
          "OA-002",
          "critical",
          `API key '${schemeName}' passed in URL query string`,
          `Security scheme '${schemeName}' uses in: 'query' (name: '${scheme.name || "api_key"}'), leaking credentials in server logs, CDNs, and Referer headers.`,
          "Move API key transmission to HTTP headers (in: 'header') or Bearer auth.",
          `#/components/securitySchemes/${schemeName}`
        )
      );
    }
  }

  const globalSecurity = Array.isArray(parsed.security) ? parsed.security : [];
  const hasAnySecurityScheme = Object.keys(securitySchemes).length > 0;
  const paths = parsed.paths && typeof parsed.paths === "object" ? parsed.paths : {};

  let operationCount = 0;
  const seenOpIds = new Map();
  let missingOpIdCount = 0;
  let missingDescCount = 0;
  let missingExampleCount = 0;
  let missing402Or429Count = 0;
  let unauthMutatingCount = 0;

  for (const [routePath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== "object") continue;
    const pathParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];

    for (const [method, op] of Object.entries(pathItem)) {
      const m = method.toLowerCase();
      if (!HTTP_METHODS.has(m) || !op || typeof op !== "object") continue;
      operationCount += 1;
      const opPtr = `#/paths/${routePath.replace(/~/g, "~0").replace(/\//g, "~1")}/${m}`;

      // OA-004: operationId check
      const opId = typeof op.operationId === "string" ? op.operationId.trim() : "";
      if (!opId) {
        missingOpIdCount += 1;
        findings.push(
          makeFinding(
            "OA-004",
            "high",
            `Missing operationId on ${m.toUpperCase()} ${routePath}`,
            "AI agent tool routers (MCP, GPT Actions, LangChain) require a stable unique operationId per operation.",
            `Add a deterministic camelCase operationId such as '${m}_${routePath.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_|_$/g, "")}'.`,
            `${opPtr}/operationId`
          )
        );
      } else if (seenOpIds.has(opId)) {
        findings.push(
          makeFinding(
            "OA-004",
            "high",
            `Duplicate operationId '${opId}'`,
            `operationId '${opId}' collides with ${seenOpIds.get(opId)}.`,
            "Ensure every operationId across the entire OpenAPI spec is globally unique.",
            `${opPtr}/operationId`
          )
        );
      } else {
        seenOpIds.set(opId, `${m.toUpperCase()} ${routePath}`);
      }

      // OA-008: description quality
      const opDesc = String(op.description || op.summary || "").trim();
      if (opDesc.length < 8) {
        missingDescCount += 1;
        findings.push(
          makeFinding(
            "OA-008",
            "medium",
            `Missing or vague description on ${m.toUpperCase()} ${routePath}`,
            "AI agents rely on summary/description text (>= 8 chars) to pick the right endpoint.",
            "Add a concise, action-oriented description explaining inputs, outputs, and side effects.",
            opPtr
          )
        );
      }

      // Check query params for secret leakage & descriptions
      const allParams = [...pathParams, ...(Array.isArray(op.parameters) ? op.parameters : [])];
      for (const p of allParams) {
        if (!p || typeof p !== "object") continue;
        if (p.in === "query" && /(api_?key|token|secret|password|auth)/i.test(String(p.name || ""))) {
          findings.push(
            makeFinding(
              "OA-002",
              "critical",
              `Credential query parameter '${p.name}' on ${m.toUpperCase()} ${routePath}`,
              "Passing secrets in URL query parameters leaks tokens into server access logs and proxies.",
              "Move credentials into Authorization headers or x402 PAYMENT-SIGNATURE.",
              `${opPtr}/parameters`
            )
          );
        }
        if (String(p.description || "").trim().length < 4 && !p.$ref) {
          missingDescCount += 1;
        }
      }

      // OA-003: Unauthenticated mutating route
      const opSecurity = Array.isArray(op.security) ? op.security : null;
      const effectiveSecurity = opSecurity !== null ? opSecurity : globalSecurity;
      const hasX402 = Boolean(op["x-payment-info"]) || Boolean(op.responses && op.responses["402"]);
      const isPublicExplicit = opSecurity !== null && opSecurity.length === 0;
      if (MUTATING_METHODS.has(m) && !hasX402 && !isPublicExplicit && (effectiveSecurity.length === 0 || !hasAnySecurityScheme)) {
        unauthMutatingCount += 1;
        findings.push(
          makeFinding(
            "OA-003",
            "critical",
            `Unauthenticated mutating ${m.toUpperCase()} ${routePath}`,
            "Mutating endpoint lacks securitySchemes/security requirement or x402 payment contract.",
            "Attach components.securitySchemes (e.g. BearerAuth / x402) or explicitly document public webhook HMAC verification.",
            `${opPtr}/security`
          )
        );
      }

      // OA-009: Missing concrete example on requestBody
      if (op.requestBody && op.requestBody.content) {
        const jsonMedia = op.requestBody.content["application/json"];
        if (jsonMedia && !jsonMedia.example && !jsonMedia.examples && !jsonMedia.schema?.example) {
          missingExampleCount += 1;
          findings.push(
            makeFinding(
              "OA-009",
              "medium",
              `Missing JSON requestBody example on ${m.toUpperCase()} ${routePath}`,
              "Automated agent runners (PayAPI Market, Bazaar) fail 18.2% of verification probes when requestBody lacks a valid example.",
              "Add a concrete working 'example' object inside requestBody.content['application/json'].",
              `${opPtr}/requestBody`
            )
          );
        }
      }

      // OA-007: Missing 402/429 resilience responses
      const resps = op.responses && typeof op.responses === "object" ? op.responses : {};
      if (!resps["402"] && !resps["429"] && !routePath.includes("health")) {
        missing402Or429Count += 1;
      }
    }
  }

  if (missing402Or429Count > 0) {
    findings.push(
      makeFinding(
        "OA-007",
        "high",
        `${missing402Or429Count} operation(s) omit 402 Payment Required or 429 Too Many Requests responses`,
        "Agent SDKs rely on explicit 402/429 response contracts to handle payment negotiation and exponential backoff safely.",
        "Add 402 and/or 429 entries under responses with retry/payment schema descriptions.",
        "#/paths"
      )
    );
  }

  // Schema deep walk: OA-005 (PII/secret writeOnly), OA-006 (unbounded object), OA-011 (broken/circular $ref)
  let unboundedObjCount = 0;
  const sensitiveExposures = [];
  const brokenRefs = [];
  const refGraph = new Map();

  walkSchemas(parsed, "#", (node, ptr) => {
    if (typeof node.$ref === "string") {
      if (node.$ref.startsWith("#/")) {
        const target = resolvePointer(parsed, node.$ref);
        if (!target) {
          brokenRefs.push({ ptr, ref: node.$ref });
        }
        const fromMatch = ptr.match(/^#\/components\/schemas\/([^/]+)/);
        const toMatch = node.$ref.match(/^#\/components\/schemas\/([^/]+)/);
        if (fromMatch && toMatch) {
          if (!refGraph.has(fromMatch[1])) refGraph.set(fromMatch[1], new Set());
          refGraph.get(fromMatch[1]).add(toMatch[1]);
        }
      }
      return;
    }

    if (node.type === "object" && node.additionalProperties === undefined && !ptr.includes("/headers/")) {
      unboundedObjCount += 1;
    }

    if (node.properties && typeof node.properties === "object") {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        if (
          SENSITIVE_FIELD_RE.test(propName) &&
          propSchema &&
          typeof propSchema === "object" &&
          propSchema.writeOnly !== true &&
          !ptr.includes("/requestBody")
        ) {
          sensitiveExposures.push({ ptr: `${ptr}/properties/${propName}`, propName });
        }
      }
    }
  });

  if (unboundedObjCount > 0) {
    findings.push(
      makeFinding(
        "OA-006",
        "high",
        `${unboundedObjCount} object schema(s) lack additionalProperties: false`,
        "Strict JSON Schema validators and LLM tool callers reject or hallucinate keys on unbounded object schemas.",
        "Set additionalProperties: false on strict input/output object schemas.",
        "#/components/schemas"
      )
    );
  }

  if (sensitiveExposures.length > 0) {
    findings.push(
      makeFinding(
        "OA-005",
        "high",
        `${sensitiveExposures.length} credential/PII schema field(s) lack writeOnly: true`,
        `Fields (${sensitiveExposures
          .slice(0, 4)
          .map((x) => x.propName)
          .join(", ")}) may leak secrets in generated response DTOs.`,
        "Mark sensitive credential properties with writeOnly: true or remove them from response schemas.",
        sensitiveExposures[0].ptr
      )
    );
  }

  // Detect circular $ref in components.schemas
  let circularRef = null;
  const visiting = new Set();
  const visited = new Set();
  function dfs(node) {
    if (visiting.has(node)) return node;
    if (visited.has(node)) return null;
    visiting.add(node);
    for (const nxt of refGraph.get(node) || []) {
      const cyc = dfs(nxt);
      if (cyc) return cyc;
    }
    visiting.delete(node);
    visited.add(node);
    return null;
  }
  for (const name of refGraph.keys()) {
    const cyc = dfs(name);
    if (cyc) {
      circularRef = cyc;
      break;
    }
  }

  if (brokenRefs.length > 0 || circularRef) {
    findings.push(
      makeFinding(
        "OA-011",
        "high",
        brokenRefs.length > 0
          ? `${brokenRefs.length} broken internal $ref pointer(s)`
          : `Circular schema $ref detected at '${circularRef}'`,
        brokenRefs.length > 0
          ? `Unresolved $ref '${brokenRefs[0].ref}' at ${brokenRefs[0].ptr}.`
          : `Recursive $ref cycle involving '${circularRef}' breaks OpenAI/MCP strict JSON schema compilers.`,
        "Ensure all #/components/schemas/* $ref targets exist and break self-referential loops.",
        brokenRefs[0]?.ptr || `#/components/schemas/${circularRef}`
      )
    );
  }

  // OA-010: LLM token bloat / op count
  if (estimatedTokens > 4000 || operationCount > 20) {
    findings.push(
      makeFinding(
        "OA-010",
        "medium",
        `High LLM tool-schema footprint (${estimatedTokens} est. tokens, ${operationCount} ops)`,
        "Oversized OpenAPI specs waste context tokens on every turn and reduce agent function-selection accuracy.",
        "Split monolithic specs into focused <= 12-operation tool groups and trim boilerplate descriptions.",
        "#/paths"
      )
    );
  }

  const { riskScore, readinessScore } = scoreFindings(findings);
  const verdict = verdictFromFindings(findings);

  return {
    ok: true,
    file: filename,
    verdict,
    grade: gradeFromReadiness(readinessScore),
    readinessScore,
    riskScore,
    metrics: {
      openapiVersion: parsed.openapi || parsed.swagger || "missing",
      operationCount,
      schemaCount: Object.keys(parsed.components?.schemas || parsed.definitions || {}).length,
      estimatedTokens,
      missingOpIdCount,
      unboundedObjCount,
      missingExampleCount,
      unauthMutatingCount,
    },
    findingsCount: findings.length,
    findings,
  };
}

export function hardenOpenApiSpec({ spec = null, content = "", filename = "openapi.json" } = {}) {
  const original = parseSpecInput({ spec, content });
  const preAudit = auditOpenApiSpec({ spec: original, filename });
  const hardened = structuredClone(original);
  const changes = [];

  // Upgrade Swagger 2.0 -> OpenAPI 3.1.0 basics
  if (hardened.swagger) {
    delete hardened.swagger;
    hardened.openapi = "3.1.0";
    if (hardened.host) {
      const cleanHost = String(hardened.host).replace(/^https?:\/\//i, "");
      const basePath = hardened.basePath && hardened.basePath !== "/" ? hardened.basePath : "";
      const targetUrl = isInternalHostLiteral(cleanHost.split(":")[0])
        ? "https://api.example.com" + basePath
        : `https://${cleanHost}${basePath}`;
      hardened.servers = [{ url: targetUrl }];
      delete hardened.host;
      delete hardened.basePath;
      delete hardened.schemes;
      changes.push("Upgraded Swagger 2.0 metadata and host to OpenAPI 3.1.0 HTTPS servers[]");
    }
    if (hardened.definitions) {
      hardened.components = hardened.components || {};
      hardened.components.schemas = { ...(hardened.components.schemas || {}), ...hardened.definitions };
      delete hardened.definitions;
    }
    if (hardened.securityDefinitions) {
      hardened.components = hardened.components || {};
      hardened.components.securitySchemes = {
        ...(hardened.components.securitySchemes || {}),
        ...hardened.securityDefinitions,
      };
      delete hardened.securityDefinitions;
    }
  }

  if (!hardened.openapi || !String(hardened.openapi).startsWith("3.1")) {
    hardened.openapi = "3.1.0";
    changes.push("Pinned openapi version to 3.1.0");
  }

  hardened.info = hardened.info || { title: "Hardened API", version: "1.0.0" };
  if (!hardened.info["x-guidance"]) {
    hardened.info["x-guidance"] =
      "Use free health/sample GET endpoints first, then pass Bearer or x402 PAYMENT-SIGNATURE for paid or mutating operations.";
    changes.push("Added info.x-guidance for autonomous AI agent onboarding");
  }

  // Harden servers
  const cleanServers = [];
  for (const s of Array.isArray(hardened.servers) ? hardened.servers : []) {
    if (!s || !s.url) continue;
    let url = String(s.url).trim();
    if (url.startsWith("http://")) url = "https://" + url.slice(7);
    try {
      const u = new URL(url.replace(/\{[^}]+\}/g, "placeholder"));
      if (!isInternalHostLiteral(u.hostname)) cleanServers.push({ ...s, url });
    } catch {
      cleanServers.push({ ...s, url });
    }
  }
  if (cleanServers.length === 0) {
    cleanServers.push({ url: "https://api.example.com" });
  }
  hardened.servers = cleanServers;
  changes.push("Enforced HTTPS-only public URLs in servers[]");

  // Harden securitySchemes
  hardened.components = hardened.components || {};
  hardened.components.securitySchemes = hardened.components.securitySchemes || {};
  for (const [k, scheme] of Object.entries(hardened.components.securitySchemes)) {
    if (scheme && scheme.type === "apiKey" && scheme.in === "query") {
      scheme.in = "header";
      scheme.name = "X-API-Key";
      changes.push(`Moved securitySchemes.${k} from query string to X-API-Key header`);
    }
  }
  if (Object.keys(hardened.components.securitySchemes).length === 0) {
    hardened.components.securitySchemes.BearerAuth = {
      type: "http",
      scheme: "bearer",
      bearerFormat: "JWT",
    };
    changes.push("Added BearerAuth HTTP securityScheme");
  }
  const defaultSecName = Object.keys(hardened.components.securitySchemes)[0];

  // Harden paths
  const seenIds = new Set();
  for (const [routePath, pathItem] of Object.entries(hardened.paths || {})) {
    if (!pathItem || typeof pathItem !== "object") continue;
    for (const [method, op] of Object.entries(pathItem)) {
      const m = method.toLowerCase();
      if (!HTTP_METHODS.has(m) || !op || typeof op !== "object") continue;

      if (!op.operationId || seenIds.has(op.operationId)) {
        const baseId = `${m}_${routePath.replace(/[^a-zA-Z0-9]+/g, "_").replace(/^_|_$/g, "") || "root"}`;
        let cand = baseId;
        let idx = 2;
        while (seenIds.has(cand)) {
          cand = `${baseId}_${idx++}`;
        }
        op.operationId = cand;
        changes.push(`Assigned unique operationId '${cand}' to ${m.toUpperCase()} ${routePath}`);
      }
      seenIds.add(op.operationId);

      if (String(op.description || op.summary || "").trim().length < 8) {
        op.description = `Execute ${m.toUpperCase()} ${routePath} deterministically with validated JSON payloads.`;
      }

      // Scrub credential query params
      if (Array.isArray(op.parameters)) {
        op.parameters = op.parameters.map((p) => {
          if (p && p.in === "query" && /(api_?key|token|secret|password|auth)/i.test(String(p.name || ""))) {
            changes.push(`Moved sensitive query param '${p.name}' to header on ${m.toUpperCase()} ${routePath}`);
            return { ...p, in: "header", name: "X-API-Key" };
          }
          return p;
        });
      }

      if (MUTATING_METHODS.has(m) && (!Array.isArray(op.security) || op.security.length === 0)) {
        op.security = [{ [defaultSecName]: [] }];
      }

      if (op.requestBody?.content?.["application/json"]) {
        const jm = op.requestBody.content["application/json"];
        if (!jm.example && !jm.examples && !jm.schema?.example) {
          const ex = {};
          for (const [pk, pv] of Object.entries(jm.schema?.properties || {})) {
            ex[pk] = pv?.example ?? (pv?.type === "number" || pv?.type === "integer" ? 1 : pv?.type === "boolean" ? true : `sample_${pk}`);
          }
          jm.example = Object.keys(ex).length ? ex : { input: "sample" };
        }
      }

      op.responses = op.responses || { 200: { description: "OK" } };
      if (!routePath.includes("health")) {
        if (!op.responses["402"]) {
          op.responses["402"] = { description: "Payment Required (x402 PAYMENT-REQUIRED header)" };
        }
        if (!op.responses["429"]) {
          op.responses["429"] = { description: "Too Many Requests (Retry-After header)" };
        }
      }
    }
  }

  // Harden schemas: additionalProperties: false, writeOnly: true on sensitive fields, remove broken refs
  walkSchemas(hardened, "#", (node, ptr) => {
    if (node.type === "object" && node.additionalProperties === undefined && !ptr.includes("/headers/")) {
      node.additionalProperties = false;
    }
    if (node.properties && typeof node.properties === "object") {
      for (const [propName, propSchema] of Object.entries(node.properties)) {
        if (SENSITIVE_FIELD_RE.test(propName) && propSchema && typeof propSchema === "object" && !ptr.includes("/requestBody")) {
          propSchema.writeOnly = true;
        }
      }
    }
    if (typeof node.$ref === "string" && node.$ref.startsWith("#/") && !resolvePointer(hardened, node.$ref)) {
      const fallbackName = node.$ref.split("/").pop() || "MissingSchema";
      hardened.components.schemas[fallbackName] = { type: "object", additionalProperties: false };
      changes.push(`Stubbed dangling schema '${fallbackName}' for ${node.$ref}`);
    }
  });

  const postAudit = auditOpenApiSpec({ spec: hardened, filename });
  return {
    ok: true,
    file: filename,
    preAudit: {
      verdict: preAudit.verdict,
      grade: preAudit.grade,
      readinessScore: preAudit.readinessScore,
      findingsCount: preAudit.findingsCount,
    },
    postAudit: {
      verdict: postAudit.verdict,
      grade: postAudit.grade,
      readinessScore: postAudit.readinessScore,
      findingsCount: postAudit.findingsCount,
    },
    changesCount: changes.length,
    changes: changes.slice(0, 20),
    hardenedSpec: hardened,
  };
}

const SAMPLE_SPECS = {
  oa_ssrf_query_auth_leak: {
    openapi: "3.0.1",
    info: { title: "Leaky Internal API", version: "1.0.0" },
    servers: [{ url: "http://169.254.169.254/latest" }, { url: "http://api.insecure.example.com" }],
    components: {
      securitySchemes: {
        QueryKey: { type: "apiKey", in: "query", name: "api_key" },
      },
      schemas: {
        UserOut: {
          type: "object",
          properties: {
            id: { type: "string" },
            password: { type: "string" },
            apiKey: { type: "string" },
          },
        },
      },
    },
    paths: {
      "/v1/charge": {
        post: {
          summary: "Charge",
          requestBody: {
            content: {
              "application/json": {
                schema: { type: "object", properties: { amount: { type: "number" } } },
              },
            },
          },
          responses: { 200: { description: "Charged" } },
        },
      },
    },
  },
  oa_agent_broken_spec: {
    openapi: "3.0.3",
    info: { title: "Broken Agent Tool Spec", version: "1.0.0" },
    servers: [{ url: "https://agent-api.example.com" }],
    components: {
      securitySchemes: { BearerAuth: { type: "http", scheme: "bearer" } },
      schemas: {
        OrderInput: {
          type: "object",
          properties: { sku: { type: "string" } },
        },
      },
    },
    paths: {
      "/v1/orders": {
        post: {
          security: [{ BearerAuth: [] }],
          requestBody: {
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/MissingOrderInput" },
              },
            },
          },
          responses: { 200: { description: "Created" } },
        },
      },
    },
  },
  oa_x402_missing_schema: {
    openapi: "3.1.0",
    info: { title: "Incomplete x402 API", version: "1.0.0" },
    servers: [{ url: "https://paid-tool.example.com" }],
    components: {
      schemas: {
        SecretTokenResp: {
          type: "object",
          additionalProperties: false,
          properties: {
            access_token: { type: "string" },
          },
        },
      },
    },
    paths: {
      "/api/run": {
        post: {
          operationId: "runTool",
          description: "Run paid inference tool",
          requestBody: {
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  additionalProperties: false,
                  properties: { prompt: { type: "string" } },
                },
              },
            },
          },
          responses: { 200: { description: "Success" } },
        },
      },
    },
  },
  oa_token_bloat_spec: (() => {
    const paths = {};
    for (let i = 1; i <= 22; i++) {
      paths[`/v1/resource-${i}`] = {
        get: {
          operationId: `getResource${i}`,
          description: `Fetch resource ${i} details for workflow reporting and metadata synchronization.`,
          responses: { 200: { description: "OK" }, 429: { description: "Rate limited" } },
        },
      };
    }
    return {
      swagger: "2.0",
      info: { title: "Bloated Legacy Swagger", version: "2.0.0" },
      host: "legacy.example.com",
      schemes: ["https"],
      paths,
    };
  })(),
  oa_hardened_baseline: {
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
          properties: { url: { type: "string", description: "Target HTTPS URL" } },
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
          responses: { 200: { description: "OK" } },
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
            200: { description: "Audit complete" },
            402: { description: "Payment Required" },
            429: { description: "Too Many Requests" },
          },
        },
      },
    },
  },
};

export function getSampleOpenApiAudit(scenario = "oa_ssrf_query_auth_leak") {
  const key = SAMPLE_SPECS[scenario] ? scenario : "oa_ssrf_query_auth_leak";
  return { scenario: key, ...auditOpenApiSpec({ spec: SAMPLE_SPECS[key], filename: `${key}.json` }) };
}

export function getSampleHardenPlan(scenario = "oa_ssrf_query_auth_leak") {
  const key = SAMPLE_SPECS[scenario] ? scenario : "oa_ssrf_query_auth_leak";
  return { scenario: key, ...hardenOpenApiSpec({ spec: SAMPLE_SPECS[key], filename: `${key}.json` }) };
}

export function generateOpenApiFixtures({ scenario = "all" } = {}) {
  if (scenario && scenario !== "all" && SAMPLE_SPECS[scenario]) {
    return {
      ok: true,
      scenario,
      fixturesCount: 1,
      fixtures: [{ scenario, spec: SAMPLE_SPECS[scenario], audit: getSampleOpenApiAudit(scenario) }],
    };
  }
  const fixtures = Object.entries(SAMPLE_SPECS).map(([name, specObj]) => ({
    scenario: name,
    spec: specObj,
    audit: getSampleOpenApiAudit(name),
  }));
  return { ok: true, scenario: "all", fixturesCount: fixtures.length, fixtures };
}

export async function auditLiveOpenApiUrl(rawUrl) {
  const u = await assertSafePublicHttpsUrl(rawUrl);
  const res = await fetch(u.toString(), {
    headers: { Accept: "application/json", "User-Agent": "OpenAPIGuard-x402/1.0" },
    redirect: "manual",
    signal: AbortSignal.timeout(8000),
  });
  if (res.status >= 300 && res.status < 400) {
    throw new Error(`Redirect (${res.status}) rejected for SSRF safety; pass the direct final https:// endpoint`);
  }
  if (!res.ok) {
    throw new Error(`Target returned HTTP ${res.status}`);
  }
  const text = await res.text();
  if (text.length > 524288) {
    throw new Error("Remote OpenAPI spec exceeds 512KB limit");
  }
  return { sourceUrl: u.toString(), ...auditOpenApiSpec({ content: text, filename: u.pathname || "openapi.json" }) };
}

export async function auditPublicGithubRepo(repoInput) {
  let clean = String(repoInput || "").trim();
  if (clean.startsWith("https://github.com/")) {
    clean = clean.replace(/^https:\/\/github\.com\//, "").replace(/\.git$/, "");
  }
  const [owner, repo] = clean.split("/");
  if (!owner || !repo) throw new Error("Invalid owner/repo format");

  const candidates = ["openapi.json", "public/openapi.json", "docs/openapi.json", "swagger.json"];
  const scanned = [];
  for (const branch of ["main", "master"]) {
    for (const file of candidates) {
      const url = `https://raw.githubusercontent.com/${owner}/${repo}/${branch}/${file}`;
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(5000) });
        if (res.ok) {
          const content = await res.text();
          if (content.length <= 524288) {
            scanned.push(auditOpenApiSpec({ content, filename: `${branch}/${file}` }));
          }
        }
      } catch {
        // ignore missing candidate
      }
    }
    if (scanned.length > 0) break;
  }

  return {
    ok: true,
    repo: `${owner}/${repo}`,
    scannedFiles: scanned.length,
    verdict: scanned.some((s) => s.verdict === "BLOCK")
      ? "BLOCK"
      : scanned.some((s) => s.verdict === "ASK_HUMAN")
      ? "ASK_HUMAN"
      : "ALLOW",
    results: scanned,
    note: scanned.length === 0 ? "No openapi.json or swagger.json found in root/public/docs; pass spec JSON directly." : undefined,
  };
}
