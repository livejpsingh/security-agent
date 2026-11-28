import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { CoworkerAgent } from "../agent/coworker.ts";
import type { Severity } from "../types.ts";

const START_TIME = Date.now();

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body, null, 2);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(payload);
}

function readBody(req: IncomingMessage, maxBytes = 1024 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error("Request body too large"));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function verifySlackSignature(req: IncomingMessage, rawBody: string, secret: string): boolean {
  const ts = req.headers["x-slack-request-timestamp"];
  const sig = req.headers["x-slack-signature"];
  if (typeof ts !== "string" || typeof sig !== "string") return false;
  const base = `v0:${ts}:${rawBody}`;
  const expected = `v0=${createHmac("sha256", secret).update(base).digest("hex")}`;
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(sig, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function renderChatHtml(): string {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>SentinelTrace — Autonomous Security Co-Worker</title>
  <style>
    :root { color-scheme: dark; --bg: #0b0f17; --panel: #131a26; --border: #233046; --accent: #38bdf8; --text: #e2e8f0; --muted: #94a3b8; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); display: grid; grid-template-columns: 320px 1fr; height: 100vh; }
    aside { border-right: 1px solid var(--border); background: var(--panel); padding: 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 16px; }
    main { display: flex; flex-direction: column; height: 100vh; }
    header { padding: 14px 20px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; background: var(--panel); }
    .badge { font-size: 12px; padding: 3px 8px; border-radius: 999px; background: rgba(56,189,248,.15); color: var(--accent); border: 1px solid rgba(56,189,248,.35); }
    #messages { flex: 1; overflow-y: auto; padding: 20px; display: flex; flex-direction: column; gap: 12px; }
    .msg { max-width: 820px; padding: 12px 14px; border-radius: 10px; line-height: 1.5; white-space: pre-wrap; font-size: 14px; border: 1px solid var(--border); }
    .msg.user { align-self: flex-end; background: #1e293b; }
    .msg.assistant { align-self: flex-start; background: var(--panel); }
    form { display: flex; gap: 10px; padding: 14px 20px; border-top: 1px solid var(--border); background: var(--panel); }
    input[type="text"] { flex: 1; padding: 10px 12px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--text); font-size: 14px; }
    button { padding: 10px 16px; border-radius: 8px; border: 0; background: var(--accent); color: #082f49; font-weight: 600; cursor: pointer; }
    button.ghost { background: transparent; color: var(--text); border: 1px solid var(--border); padding: 6px 10px; font-size: 12px; }
    h3 { margin: 0 0 8px; font-size: 13px; text-transform: uppercase; letter-spacing: .05em; color: var(--muted); }
    .card { padding: 10px; border: 1px solid var(--border); border-radius: 8px; background: var(--bg); font-size: 12px; }
    .quick { display: flex; flex-wrap: wrap; gap: 6px; }
  </style>
</head>
<body>
  <aside>
    <div>
      <h3>SentinelTrace Co-Worker</h3>
      <div class="card" id="statusCard">Loading daemon status...</div>
    </div>
    <div>
      <h3>Quick Commands</h3>
      <div class="quick">
        <button class="ghost" onclick="sendCmd('/status')">/status</button>
        <button class="ghost" onclick="sendCmd('/cases')">/cases</button>
        <button class="ghost" onclick="sendCmd('/recall')">/recall</button>
        <button class="ghost" onclick="sendCmd('/help')">/help</button>
      </div>
    </div>
    <div>
      <h3>Persisted Cases</h3>
      <div id="casesList" class="card">Loading...</div>
    </div>
    <div>
      <h3>Learned Memory & Rules</h3>
      <div id="memoryBox" class="card">Loading...</div>
    </div>
  </aside>
  <main>
    <header>
      <strong>/chat — Persistent Defensive Security Co-Worker</strong>
      <span class="badge">Daemon Active</span>
    </header>
    <div id="messages"></div>
    <form id="chatForm">
      <input id="chatInput" type="text" placeholder="Ask SentinelTrace or run /scan <path>, /remember <fact>, /watch <path>..." autocomplete="off" />
      <button type="submit">Send</button>
    </form>
  </main>
  <script>
    const msgEl = document.getElementById('messages');
    const inputEl = document.getElementById('chatInput');

    function renderMessages(list) {
      msgEl.innerHTML = '';
      for (const m of list) {
        const div = document.createElement('div');
        div.className = 'msg ' + m.role;
        div.textContent = m.content;
        msgEl.appendChild(div);
      }
      msgEl.scrollTop = msgEl.scrollHeight;
    }

    async function refreshState() {
      const [hist, cases, mem, watches] = await Promise.all([
        fetch('/api/chat').then(r => r.json()),
        fetch('/api/cases').then(r => r.json()),
        fetch('/api/memory').then(r => r.json()),
        fetch('/api/watches').then(r => r.json()),
      ]);
      renderMessages(hist.messages || []);
      document.getElementById('statusCard').textContent =
        'Cases: ' + cases.length + ' | Watches: ' + watches.length + ' | Rules: ' + (mem.customRules?.length || 0);
      document.getElementById('casesList').textContent =
        cases.length ? cases.map(c => c.caseId + ' (' + c.reports.length + ' reports)').join('\\n') : 'No cases yet.';
      document.getElementById('memoryBox').textContent =
        'Facts: ' + (mem.facts?.length || 0) + '\\nCustom Rules: ' + (mem.customRules?.length || 0) + '\\nSuppressions: ' + (mem.suppressions?.length || 0);
    }

    async function sendCmd(text) {
      await fetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: text })
      });
      await refreshState();
    }

    document.getElementById('chatForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const text = inputEl.value.trim();
      if (!text) return;
      inputEl.value = '';
      await sendCmd(text);
    });

    refreshState();
  </script>
</body>
</html>`;
}

export function createCoworkerHttpServer(
  workspaceRoot = process.cwd(),
  options?: { enableWatchLoop?: boolean; watchTickMs?: number },
): { server: Server; agent: CoworkerAgent; stop: () => void } {
  const agent = new CoworkerAgent(workspaceRoot);

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? "/", "http://localhost");
    const method = req.method ?? "GET";

    try {
      if (method === "GET" && (url.pathname === "/" || url.pathname === "/chat")) {
        res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
        res.end(renderChatHtml());
        return;
      }

      if (method === "GET" && url.pathname === "/api/health") {
        sendJson(res, 200, {
          status: "ok",
          service: "sentinel-trace",
          version: "0.3.0",
          uptimeSeconds: Math.floor((Date.now() - START_TIME) / 1000),
          watches: agent.listWatches().length,
        });
        return;
      }

      if (method === "GET" && url.pathname === "/api/chat") {
        sendJson(res, 200, { messages: agent.getChatHistory(100) });
        return;
      }

      if (method === "POST" && url.pathname === "/api/chat") {
        const body = JSON.parse(await readBody(req)) as { message?: string };
        if (!body.message || typeof body.message !== "string") {
          sendJson(res, 400, { error: "Missing 'message' string" });
          return;
        }
        const reply = await agent.handleMessage(body.message, "web");
        sendJson(res, 200, { reply });
        return;
      }

      if (method === "GET" && url.pathname === "/api/cases") {
        sendJson(res, 200, agent.store.listCases());
        return;
      }

      if (method === "GET" && url.pathname.startsWith("/api/cases/")) {
        const id = decodeURIComponent(url.pathname.slice("/api/cases/".length));
        const rec = agent.store.getCase(id);
        if (!rec) {
          sendJson(res, 404, { error: "Case not found" });
          return;
        }
        sendJson(res, 200, rec);
        return;
      }

      if (method === "GET" && url.pathname === "/api/memory") {
        sendJson(res, 200, agent.memory.load());
        return;
      }

      if (method === "POST" && url.pathname === "/api/memory/fact") {
        const body = JSON.parse(await readBody(req)) as { fact?: string; tags?: string[] };
        if (!body.fact) {
          sendJson(res, 400, { error: "Missing 'fact'" });
          return;
        }
        sendJson(res, 201, agent.memory.rememberFact(body.fact, body.tags ?? [], "api"));
        return;
      }

      if (method === "POST" && url.pathname === "/api/memory/rule") {
        const body = JSON.parse(await readBody(req)) as {
          id?: string;
          title?: string;
          severity?: Severity;
          pattern?: string;
          rationale?: string;
        };
        if (!body.id || !body.title || !body.severity || !body.pattern) {
          sendJson(res, 400, { error: "Missing rule fields (id, title, severity, pattern)" });
          return;
        }
        sendJson(
          res,
          201,
          agent.memory.addCustomRule({
            id: body.id,
            title: body.title,
            severity: body.severity,
            pattern: body.pattern,
            rationale: body.rationale ?? "API-registered custom rule",
          }),
        );
        return;
      }

      if (method === "POST" && url.pathname === "/api/memory/suppress") {
        const body = JSON.parse(await readBody(req)) as { ruleId?: string; reason?: string; targetPattern?: string };
        if (!body.ruleId || !body.reason) {
          sendJson(res, 400, { error: "Missing ruleId or reason" });
          return;
        }
        sendJson(res, 201, agent.memory.suppressRule(body.ruleId, body.reason, body.targetPattern));
        return;
      }

      if (method === "GET" && url.pathname === "/api/watches") {
        sendJson(res, 200, agent.listWatches());
        return;
      }

      if (method === "POST" && url.pathname === "/api/watches") {
        const body = JSON.parse(await readBody(req)) as {
          targetPath?: string;
          caseId?: string;
          intervalSeconds?: number;
          notifyOnSeverity?: Severity;
        };
        if (!body.targetPath) {
          sendJson(res, 400, { error: "Missing targetPath" });
          return;
        }
        sendJson(res, 201, agent.addWatch(body.targetPath, body));
        return;
      }

      if (method === "POST" && url.pathname === "/api/watches/tick") {
        const results = await agent.tickWatches(true);
        sendJson(res, 200, { results });
        return;
      }

      if (method === "GET" && url.pathname === "/api/outbox") {
        sendJson(res, 200, { alerts: agent.notifier.readOutbox(50) });
        return;
      }

      if (method === "POST" && url.pathname === "/api/slack/events") {
        const raw = await readBody(req);
        const secret = process.env.SENTINEL_SLACK_SIGNING_SECRET;
        if (secret && !verifySlackSignature(req, raw, secret)) {
          sendJson(res, 401, { error: "Invalid Slack signature" });
          return;
        }
        const payload = JSON.parse(raw) as {
          type?: string;
          challenge?: string;
          event?: { type?: string; text?: string; bot_id?: string };
        };
        if (payload.type === "url_verification" && payload.challenge) {
          sendJson(res, 200, { challenge: payload.challenge });
          return;
        }
        if (payload.event?.text && !payload.event.bot_id) {
          const cleaned = payload.event.text.replace(/<@[^>]+>\s*/g, "").trim();
          const reply = await agent.handleMessage(cleaned, "slack");
          sendJson(res, 200, { ok: true, reply: reply.content });
          return;
        }
        sendJson(res, 200, { ok: true });
        return;
      }

      sendJson(res, 404, { error: "Not found" });
    } catch (err) {
      sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  let timer: NodeJS.Timeout | undefined;
  if (options?.enableWatchLoop !== false) {
    timer = setInterval(() => {
      void agent.tickWatches(false);
    }, options?.watchTickMs ?? 30_000);
    timer.unref();
  }

  return {
    server,
    agent,
    stop: () => {
      if (timer) clearInterval(timer);
      server.close();
    },
  };
}
