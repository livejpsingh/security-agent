import { appendFileSync, existsSync, mkdirSync, readFileSync } from "node:fs";
import { createConnection } from "node:net";
import { join } from "node:path";
import type { Severity } from "../types.ts";

export interface AlertPayload {
  title: string;
  severity: Severity;
  summary: string;
  target?: string;
  caseId?: string;
  timestamp: string;
}

export interface DispatchResult {
  channel: "outbox" | "slack" | "webhook" | "email";
  status: "sent" | "logged" | "failed";
  detail?: string;
}

export class ChannelNotifier {
  readonly outboxPath: string;

  constructor(workspaceRoot = process.cwd()) {
    const dir = join(workspaceRoot, ".sentinel-trace");
    mkdirSync(dir, { recursive: true });
    this.outboxPath = join(dir, "outbox.jsonl");
  }

  readOutbox(limit = 25): AlertPayload[] {
    if (!existsSync(this.outboxPath)) return [];
    const lines = readFileSync(this.outboxPath, "utf8")
      .split(/\r?\n/)
      .filter(Boolean);
    return lines
      .slice(-limit)
      .map((l) => JSON.parse(l) as AlertPayload)
      .reverse();
  }

  async dispatch(alert: AlertPayload): Promise<DispatchResult[]> {
    const results: DispatchResult[] = [];
    appendFileSync(this.outboxPath, `${JSON.stringify(alert)}\n`, "utf8");
    results.push({ channel: "outbox", status: "logged" });

    const slackUrl = process.env.SENTINEL_SLACK_WEBHOOK_URL;
    if (slackUrl) {
      try {
        const res = await fetch(slackUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            text: `*[SentinelTrace | ${alert.severity.toUpperCase()}]* ${alert.title}\n${alert.summary}${
              alert.target ? `\nTarget: \`${alert.target}\`` : ""
            }`,
          }),
        });
        results.push({ channel: "slack", status: res.ok ? "sent" : "failed", detail: `HTTP ${res.status}` });
      } catch (err) {
        results.push({ channel: "slack", status: "failed", detail: err instanceof Error ? err.message : String(err) });
      }
    }

    const webhookUrl = process.env.SENTINEL_WEBHOOK_URL;
    if (webhookUrl) {
      try {
        const res = await fetch(webhookUrl, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(alert),
        });
        results.push({ channel: "webhook", status: res.ok ? "sent" : "failed", detail: `HTTP ${res.status}` });
      } catch (err) {
        results.push({ channel: "webhook", status: "failed", detail: err instanceof Error ? err.message : String(err) });
      }
    }

    const smtpHost = process.env.SENTINEL_SMTP_HOST;
    const emailFrom = process.env.SENTINEL_EMAIL_FROM;
    const emailTo = process.env.SENTINEL_EMAIL_TO;
    if (smtpHost && emailFrom && emailTo) {
      const smtpPort = Number(process.env.SENTINEL_SMTP_PORT ?? "25");
      try {
        await this.sendPlainSmtp(smtpHost, smtpPort, emailFrom, emailTo, alert);
        results.push({ channel: "email", status: "sent", detail: `${smtpHost}:${smtpPort}` });
      } catch (err) {
        results.push({ channel: "email", status: "failed", detail: err instanceof Error ? err.message : String(err) });
      }
    }

    return results;
  }

  private sendPlainSmtp(
    host: string,
    port: number,
    from: string,
    to: string,
    alert: AlertPayload,
  ): Promise<void> {
    return new Promise((resolve, reject) => {
      const socket = createConnection({ host, port });
      socket.setTimeout(5000);
      const commands = [
        `EHLO sentinel-trace.local\r\n`,
        `MAIL FROM:<${from}>\r\n`,
        `RCPT TO:<${to}>\r\n`,
        `DATA\r\n`,
        `From: ${from}\r\nTo: ${to}\r\nSubject: [SentinelTrace ${alert.severity.toUpperCase()}] ${alert.title}\r\n\r\n${alert.summary}\r\n.\r\n`,
        `QUIT\r\n`,
      ];
      let step = 0;

      socket.on("data", () => {
        if (step < commands.length) {
          socket.write(commands[step++]);
        } else {
          socket.end();
          resolve();
        }
      });
      socket.on("timeout", () => {
        socket.destroy();
        reject(new Error("SMTP timeout"));
      });
      socket.on("error", (err) => reject(err));
    });
  }
}
