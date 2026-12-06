/**
 * A client for `airlock serve`: ask whether a tool call may run, get Airlock's verdict.
 *
 * It fails closed: whatever goes wrong (no server, a refused token, a timeout, an answer
 * that is not a verdict, a token file that cannot be read) comes back as a `deny` verdict,
 * never as an exception and never as an allow. Standard library only (`node:http`,
 * `node:https`, `node:fs`).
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
  /** A file whose first token line is used, read on each check. Default `$AIRLOCK_SERVE_TOKEN_FILE`. */
  tokenFile?: string;
  /** Milliseconds before the whole check is refused (a deadline, not an idle timeout). Default 5000. */
  timeoutMs?: number;
}

/** Why a check could not be made, and whether trying again may help. */
class CheckFailed extends Error {
  constructor(
    message: string,
    readonly retryable: boolean,
  ) {
    super(message);
  }
}

/**
 * A `deny` verdict for a check that could not be made. `retryable` is true only where
 * trying again may help (no answer, a timeout, a server error): a refused token or a
 * malformed request fails the same way every time.
 */
export function refusal(reason: string, requestId = "client", retryable = true): Verdict {
  return {
    schema: "airlock.verdict/v1",
    request_id: requestId,
    decision: "deny",
    reason: `AIRLOCK_BLOCK: ${reason}, so the call is refused`,
    fix_hints: retryable
      ? ["The operator can check that airlock serve is running and reachable"]
      : ["The operator can check the client's configuration (URL, token) and the request"],
    block_reason: "policy_indeterminate",
    rule_id: "client_error",
    retryable,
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

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isVerdict(value: unknown): value is Verdict {
  if (!isPlainObject(value)) return false;
  const updated = value.updated_arguments;
  return (
    (value.decision === "allow" || value.decision === "deny" || value.decision === "ask") &&
    typeof value.request_id === "string" &&
    typeof value.input_digest === "string" &&
    (updated === undefined || updated === null || isPlainObject(updated))
  );
}

function serverError(status: number | undefined, body: string): CheckFailed {
  let detail = "";
  try {
    const parsed: unknown = JSON.parse(body);
    if (isPlainObject(parsed) && typeof parsed.error === "string") detail = `: ${parsed.error.slice(0, 300)}`;
  } catch {
    // no JSON error text to keep
  }
  const retryable = status === undefined || status >= 500 || status === 429;
  return new CheckFailed(`airlock serve answered HTTP ${status}${detail}`, retryable);
}

export class AirlockClient {
  readonly url: string;
  readonly timeoutMs: number;
  private readonly token: string | undefined;
  private readonly tokenFile: string | undefined;

  constructor(options: AirlockClientOptions = {}) {
    this.url = options.url ?? process.env.AIRLOCK_SERVE_URL ?? "http://127.0.0.1:8765";
    this.timeoutMs = options.timeoutMs ?? 5000;
    this.token = options.token;
    this.tokenFile = options.tokenFile ?? process.env.AIRLOCK_SERVE_TOKEN_FILE;
  }

  /** Decide one call. Never rejects: a failure is a `deny` verdict. */
  async check(request: CheckRequest): Promise<Verdict> {
    const id = request.request_id ?? undefined;
    try {
      const answer = await this.post("/v1/check", request);
      if (!isVerdict(answer)) {
        return refusal("airlock serve answered something that is not a verdict", id, false);
      }
      return answer;
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error);
      const retryable = error instanceof CheckFailed ? error.retryable : true;
      return refusal(`Airlock could not be asked (${why})`, id, retryable);
    }
  }

  private bearer(): string | undefined {
    if (this.token) return this.token;
    if (!this.tokenFile) return undefined;
    try {
      return readToken(this.tokenFile);
    } catch (error) {
      const why = error instanceof Error ? error.message : String(error);
      throw new CheckFailed(`the token file cannot be read (${why})`, false);
    }
  }

  private post(path: string, body: unknown): Promise<unknown> {
    const payload = Buffer.from(JSON.stringify(body), "utf8");
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "Content-Length": String(payload.length),
    };
    const token = this.bearer();
    if (token) headers.Authorization = `Bearer ${token}`;
    let options: RequestOptions;
    let send = httpRequest;
    if (this.url.startsWith("unix:")) {
      options = { socketPath: this.url.slice("unix:".length), path, method: "POST", headers };
    } else {
      const target = new URL(path, this.url);
      if (target.protocol !== "http:" && target.protocol !== "https:") {
        return Promise.reject(new CheckFailed(`the serve URL ${this.url} is not http, https or unix:`, false));
      }
      if (target.protocol === "https:") send = httpsRequest;
      options = { hostname: target.hostname, port: target.port, path: target.pathname, method: "POST", headers };
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      const finish = (error: Error | undefined, value?: unknown): void => {
        if (settled) return;
        settled = true;
        clearTimeout(deadline);
        if (error) reject(error);
        else resolve(value);
      };
      const req = send(options, (res: IncomingMessage) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > MAX_ANSWER_BYTES) {
            finish(new CheckFailed("the answer is too large", false));
            req.destroy();
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          if (res.statusCode !== 200) {
            finish(serverError(res.statusCode, text));
            return;
          }
          try {
            finish(undefined, JSON.parse(text));
          } catch {
            finish(new CheckFailed("the answer is not JSON", false));
          }
        });
        res.on("error", (error: Error) => finish(error));
        res.on("close", () => finish(new CheckFailed("the answer ended early", true)));
      });
      // A deadline for the whole exchange: a server that trickles bytes cannot hold it open.
      const deadline = setTimeout(() => {
        finish(new CheckFailed(`no answer in ${this.timeoutMs} ms`, true));
        req.destroy();
      }, this.timeoutMs);
      req.on("error", (error: Error) => finish(error));
      req.on("close", () => finish(new CheckFailed("the connection closed without an answer", true)));
      req.end(payload);
    });
  }
}
