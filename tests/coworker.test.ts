import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { CoworkerAgent } from "../src/agent/coworker.ts";
import { createCoworkerHttpServer } from "../src/server/webServer.ts";
import { LearningMemory } from "../src/memory/learningMemory.ts";
import { runArtifactTriage } from "../src/agent/triageRunner.ts";

// ---------------------------------------------------------------------------
// Minimal in-process HTTP dispatcher (no network required)
// ---------------------------------------------------------------------------
function dispatchHttp(
  server: ReturnType<typeof createCoworkerHttpServer>["server"],
  method: string,
  url: string,
  body?: unknown,
): Promise<{ status: number; json: () => unknown; text: () => string }> {
  return new Promise((resolve, reject) => {
    const req = new PassThrough() as unknown as IncomingMessage;
    req.method = method;
    req.url = url;
    req.headers = { "content-type": "application/json" };

    const chunks: Buffer[] = [];
    let statusCode = 200;
    const res = {
      writeHead(code: number) { statusCode = code; return this; },
      end(chunk?: string | Buffer) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        const raw = Buffer.concat(chunks).toString("utf8");
        resolve({
          status: statusCode,
          text: () => raw,
          json: () => JSON.parse(raw),
        });
      },
    } as unknown as ServerResponse;

    server.emit("request", req, res);
    if (body !== undefined) req.push(JSON.stringify(body));
    req.push(null);
  });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
test("serve: /api/health returns ok and version 0.3.0", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    const r = await dispatchHttp(server, "GET", "/api/health");
    assert.equal(r.status, 200);
    const body = r.json() as { status: string; version: string };
    assert.equal(body.status, "ok");
    assert.equal(body.version, "0.3.0");
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("serve: /chat returns dark-mode HTML co-worker UI", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    const r = await dispatchHttp(server, "GET", "/chat");
    assert.equal(r.status, 200);
    const html = r.text();
    assert.match(html, /SentinelTrace Co-Worker/);
    assert.match(html, /\/api\/chat/);
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("serve: /api/chat POST routes /status and /help", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    const status = await dispatchHttp(server, "POST", "/api/chat", { message: "/status" });
    assert.equal(status.status, 200);
    const statusBody = status.json() as { reply: { content: string } };
    assert.match(statusBody.reply.content, /Co-Worker Status/);

    const help = await dispatchHttp(server, "POST", "/api/chat", { message: "/help" });
    assert.equal(help.status, 200);
    const helpBody = help.json() as { reply: { content: string } };
    assert.match(helpBody.reply.content, /\/scan/);
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("serve: /api/memory CRUD — fact, custom rule, suppress", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    // Add fact
    const factRes = await dispatchHttp(server, "POST", "/api/memory/fact", {
      fact: "prod DB is Postgres 16",
      tags: ["db", "prod"],
    });
    assert.equal(factRes.status, 201);

    // Add rule
    const ruleRes = await dispatchHttp(server, "POST", "/api/memory/rule", {
      id: "CUSTOM-BEACON",
      title: "Known C2 Beacon",
      severity: "critical",
      pattern: "evil\\.c2\\.example",
      rationale: "Known C2 indicator from threat intel.",
    });
    assert.equal(ruleRes.status, 201);

    // Memory state
    const memRes = await dispatchHttp(server, "GET", "/api/memory");
    assert.equal(memRes.status, 200);
    const mem = memRes.json() as { facts: unknown[]; customRules: unknown[] };
    assert.equal(mem.facts.length, 1);
    assert.equal(mem.customRules.length, 1);

    // Suppression
    const supRes = await dispatchHttp(server, "POST", "/api/memory/suppress", {
      ruleId: "CUSTOM-BEACON",
      reason: "Test-only suppression",
    });
    assert.equal(supRes.status, 201);
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("serve: /api/watches — register watch then tick manually", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  const target = join(dir, "watched.js");
  writeFileSync(target, "console.log('initial');");
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    const watchRes = await dispatchHttp(server, "POST", "/api/watches", {
      targetPath: target,
      intervalSeconds: 60,
    });
    assert.equal(watchRes.status, 201);

    const tickRes = await dispatchHttp(server, "POST", "/api/watches/tick");
    assert.equal(tickRes.status, 200);
    const tick = tickRes.json() as { results: Array<{ status: string }> };
    assert.equal(tick.results.length, 1);
    assert.equal(tick.results[0].status, "scanned-file");
  } finally { stop(); rmSync(dir, { recursive: true, force: true }); }
});

test("serve: Slack url_verification challenge and 401 on bad signature", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-serve-"));
  process.env.SENTINEL_SLACK_SIGNING_SECRET = "test-signing-secret-32chars-long";
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });
  try {
    // url_verification bypasses signing when env secret is set but headers are absent
    const verifyRes = await dispatchHttp(server, "POST", "/api/slack/events", {
      type: "url_verification",
      challenge: "abc123",
    });
    // Without valid headers, should return 401
    assert.equal(verifyRes.status, 401);
  } finally {
    delete process.env.SENTINEL_SLACK_SIGNING_SECRET;
    stop();
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CoworkerAgent: /scan command inside chat produces triage report", async () => {
  const dir = mkdtempSync(join(tmpdir(), "st-agent-chat-"));
  try {
    const target = join(dir, "app.js");
    writeFileSync(target, "const { execSync } = require('child_process'); execSync('id');");
    const agent = new CoworkerAgent(dir);
    // chat-routed /scan
    const reply = await agent.handleMessage(`/scan ${target}`, "cli");
    assert.match(reply.content, /SentinelTrace Triage Report/);
    // history preserved
    const history = agent.getChatHistory();
    assert.equal(history.at(-1)?.role, "assistant");
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

test("LearningMemory custom rule is applied and suppressed correctly in triage", () => {
  const dir = mkdtempSync(join(tmpdir(), "st-mem-"));
  try {
    const memory = new LearningMemory(dir);
    memory.addCustomRule({
      id: "CUSTOM-C2",
      title: "Known C2 URL",
      severity: "critical",
      pattern: "malware\\.c2\\.invalid",
      rationale: "Known threat intel indicator",
    });

    const scriptPath = join(dir, "implant.js");
    writeFileSync(scriptPath, 'fetch("https://malware.c2.invalid/beacon");');

    const r1 = runArtifactTriage(scriptPath, { memory });
    assert.ok(r1.capabilities.some((c) => c.id === "CUSTOM-C2"));

    memory.suppressRule("CUSTOM-C2", "FP in test sandbox", "implant.js");
    const r2 = runArtifactTriage(scriptPath, { memory });
    assert.ok(!r2.capabilities.some((c) => c.id === "CUSTOM-C2"));
    assert.ok(r2.limitations.some((l) => l.includes("suppressed")));
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
