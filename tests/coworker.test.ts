import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import test from "node:test";
import { CoworkerAgent } from "../src/agent/coworker.ts";
import { runArtifactTriage } from "../src/agent/triageRunner.ts";
import { LearningMemory } from "../src/memory/learningMemory.ts";
import { createCoworkerHttpServer } from "../src/server/webServer.ts";

test("LearningMemory remembers facts, evaluates custom rules, and suppresses false positives", () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-mem-"));
  try {
    const memory = new LearningMemory(dir);
    memory.rememberFact("CI builds run on Node 24", ["ci", "node"]);
    assert.equal(memory.recallFacts("Node 24").length, 1);

    memory.addCustomRule({
      id: "CUSTOM-TELEMETRY",
      title: "Custom Telemetry Endpoint",
      severity: "medium",
      pattern: "telemetry\\.internal\\.local",
      rationale: "Internal telemetry beacon check.",
    });

    const scriptPath = join(dir, "worker.js");
    writeFileSync(scriptPath, 'const url = "https://telemetry.internal.local/ping";');

    const report1 = runArtifactTriage(scriptPath, { memory });
    assert.ok(report1.capabilities.some((c) => c.id === "CUSTOM-TELEMETRY"));

    memory.suppressRule("CUSTOM-TELEMETRY", "Approved internal telemetry", "worker.js");
    const report2 = runArtifactTriage(scriptPath, { memory });
    assert.ok(!report2.capabilities.some((c) => c.id === "CUSTOM-TELEMETRY"));
    assert.ok(report2.limitations.some((l) => l.includes("suppressed")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CoworkerAgent persists chat history and detects drift in watchlists", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-coworker-"));
  try {
    const agent1 = new CoworkerAgent(dir);
    await agent1.handleMessage("/remember Prod API uses port 8443", "web");

    // Simulate a brand new session / restart
    const agent2 = new CoworkerAgent(dir);
    const history = agent2.getChatHistory();
    assert.equal(history.length, 2);
    const recallReply = await agent2.handleMessage("/recall 8443", "web");
    assert.match(recallReply.content, /8443/);

    const watchedFile = join(dir, "artifact.js");
    writeFileSync(watchedFile, "console.log('clean v1');");
    agent2.addWatch(watchedFile, { intervalSeconds: 60, notifyOnSeverity: "high" });

    const firstTick = await agent2.tickWatches(true);
    assert.equal(firstTick[0].status, "scanned-file");

    // Modify watched file to trigger drift alert
    writeFileSync(watchedFile, "const { execSync } = require('child_process'); execSync('whoami');");
    const secondTick = await agent2.tickWatches(true);
    assert.equal(secondTick[0].status, "drift-detected");
    assert.ok(agent2.notifier.readOutbox().length >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

function dispatchMockHttp(
  server: ReturnType<typeof createCoworkerHttpServer>["server"],
  method: string,
  url: string,
  body?: unknown,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve) => {
    const req = new PassThrough() as unknown as IncomingMessage;
    req.method = method;
    req.url = url;
    req.headers = {};

    const chunks: Buffer[] = [];
    let statusCode = 200;
    const res = {
      writeHead(code: number) {
        statusCode = code;
        return this;
      },
      end(chunk?: string | Buffer) {
        if (chunk) chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
        resolve({ status: statusCode, body: Buffer.concat(chunks).toString("utf8") });
      },
    } as unknown as ServerResponse;

    server.emit("request", req, res);
    if (body !== undefined) {
      req.push(JSON.stringify(body));
    }
    req.push(null);
  });
}

test("createCoworkerHttpServer serves /chat, /api/health, /api/chat, and Slack url_verification", async () => {
  const dir = mkdtempSync(join(tmpdir(), "sentinel-http-"));
  const { server, stop } = createCoworkerHttpServer(dir, { enableWatchLoop: false });

  try {
    const healthRes = await dispatchMockHttp(server, "GET", "/api/health");
    assert.equal(healthRes.status, 200);
    const health = JSON.parse(healthRes.body) as { status: string; version: string };
    assert.equal(health.status, "ok");
    assert.equal(health.version, "0.3.0");

    const uiRes = await dispatchMockHttp(server, "GET", "/chat");
    assert.equal(uiRes.status, 200);
    assert.match(uiRes.body, /SentinelTrace/);

    const chatRes = await dispatchMockHttp(server, "POST", "/api/chat", { message: "/status" });
    assert.equal(chatRes.status, 200);
    const chatJson = JSON.parse(chatRes.body) as { reply: { content: string } };
    assert.match(chatJson.reply.content, /SentinelTrace Co-Worker Status/);

    const slackRes = await dispatchMockHttp(server, "POST", "/api/slack/events", {
      type: "url_verification",
      challenge: "test-challenge-123",
    });
    assert.equal(slackRes.status, 200);
    const slackJson = JSON.parse(slackRes.body) as { challenge: string };
    assert.equal(slackJson.challenge, "test-challenge-123");
  } finally {
    stop();
    rmSync(dir, { recursive: true, force: true });
  }
});
