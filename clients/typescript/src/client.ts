/**
 * A client for `airlock serve`: ask whether a tool call may run, get Airlock's verdict.
 *
 * It fails closed: whatever goes wrong (no server, a refused token, a timeout, an answer
 * that is not a verdict) comes back as a `deny` verdict, never as an exception and never
 * as an allow. Standard library only (`node:http`, `node:https`, `node:fs`).
 */

import { readFileSync } from "node:fs";
import { request as httpRequest, type IncomingMessage, type RequestOptions } from "node:http";
import { request as httpsRequest } from "node:https";
import type { CheckRequest, Verdict } from "./types.js";

export type { CheckContext, CheckRequest, CheckTool, Verdict } from "./types.js";

/** The longest answer the client reads: a verdict is small. */
const MAX_ANSWER_BYTES = 1_048_576;

export interface AirlockClientOptions {
  /**
   * `http://host:port`, `https://...`, or `unix:/path/to/socket`. Default
   * `$AIRLOCK_SERVE_URL`, else `http://127.0.0.1:8765`.
   */
  url?: string;
  /** The bearer token. Default: read from `tokenFile`. Optional on a Unix socket. */
  token?: string;
  /** A file whose first token line is used. Default `$AIRLOCK_SERVE_TOKEN_FILE`. */
  tokenFile?: string;
  /** Milliseconds before the check is refused. Default 5000. */
  timeoutMs?: number;
}

/** A `deny` verdict for a check that could not be made. */
export function refusal(reason: string, requestId = "client"): Verdict {
  return {
    schema: "airlock.verdict/v1",
    request_id: requestId,
    decision: "deny",
    reason: `AIRLOCK_BLOCK: ${reason}, so the call is refused`,
    fix_hints: ["The operator can check that airlock serve is running and reachable"],
    block_reason: "policy_indeterminate",
    rule_id: "client_error",
    retryable: true,
    input_digest: "",
  };
}

function readToken(path: string): string | undefined {
  for (const raw of readFileSync(path, "utf8").split(/\r?\n/)) {
    const line = raw.trim();
    if (line && !line.startsWith("#")) return line.split(/\s+/)[0];
  }
  return undefined;
}

function isVerdict(value: unknown): value is Verdict {
  if (typeof value !== "object" || value === null) return false;
  const v = value as Record<string, unknown>;
  return (
    (v.decision === "allow" || v.decision === "deny" || v.decision === "ask") &&
    typeof v.request_id === "string" &&
    typeof v.input_digest === "string"
  );
}

export class AirlockClient {
  readonly url: string;
  readonly timeoutMs: number;
  private readonly token: string | undefined;

  constructor(options: AirlockClientOptions = {}) {
    this.url = options.url ?? process.env.AIRLOCK_SERVE_URL ?? "http://127.0.0.1:8765";
    this.timeoutMs = options.timeoutMs ?? 5000;
    const tokenFile = options.tokenFile ?? process.env.AIRLOCK_SERVE_TOKEN_FILE;
    this.token = options.token ?? (tokenFile ? readToken(tokenFile) : undefined);
  }

  /** Decide one call. Never rejects: a failure is a `deny` verdict. */
  async check(request: CheckRequest): Promise<Verdict> {
    const id = request.request_id ?? undefined;
    try {
      const answer = await this.post("/v1/check", request);
      if (!isVerdict(answer)) return refusal("airlock serve answered something that is not a verdict", id);
      return answer;
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error);
      return refusal(`Airlock could not be asked (${why})`, id);
    }
  }

  private post(path: string, body: unknown): Promise<unknown> {
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Content-Length": String(payload.length),
    };
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    let options: RequestOptions;
    let send = httpRequest;
    if (this.url.startsWith("unix:")) {
      options = { socketPath: this.url.slice("unix:".length), path, method: "POST", headers };
    } else {
      const target = new URL(path, this.url);
      if (target.protocol !== "http:" && target.protocol !== "https:") {
        return Promise.reject(new Error(`the serve URL ${this.url} is not http, https or unix:`));
      }
      if (target.protocol === "https:") send = httpsRequest;
      options = { hostname: target.hostname, port: target.port, path: target.pathname, method: "POST", headers };
    }
    return new Promise((resolve, reject) => {
      const req = send(options, (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_ANSWER_BYTES) {
            req.destroy(new Error("the answer is too large"));
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          if (res.statusCode !== 200) {
            reject(new Error(`airlock serve answered HTTP ${res.statusCode}`));
            return;
          }
          try {
            resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")));
          } catch {
            reject(new Error("the answer is not JSON"));
          }
        });
        res.on("error", reject);
      });
      req.setTimeout(this.timeoutMs, () => req.destroy(new Error(`no answer in ${this.timeoutMs} ms`)));
      req.on("error", reject);
      req.end(payload);
    });
  }
}
