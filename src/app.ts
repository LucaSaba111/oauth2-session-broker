// HTTP layer (Express 5). Input validation, rate limiting, response hygiene and error mapping;
// all the decisions are in broker.ts and session.ts.
import express, { type NextFunction, type Request, type Response } from "express";
import type { Broker } from "./broker.ts";
import { formatContext, parseContext } from "./context.ts";
import { AuthError } from "./errors.ts";
import { isRecord } from "./http.ts";
import type { Logger } from "./log.ts";
import { RateLimiter } from "./ratelimit.ts";
import type { Session, SessionIssuer } from "./session.ts";

export interface AppOptions {
  broker: Broker;
  sessions: SessionIssuer;
  logger: Logger;
  devLogin: boolean;
  trustProxy?: number;
  /** Limiter for the endpoints that call the provider. */
  limiter?: RateLimiter;
}

// RFC 6749 §A.11: code is VSCHAR; real codes are short, so the length cap is tight.
const CODE_RE = /^[\x21-\x7E]{1,512}$/;
// RFC 7636 §4.1
const VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const NONCE_RE = /^[\x21-\x7E]{16,256}$/;
const BEARER_RE = /^Bearer ([\x21-\x7E]{1,4096})$/;

export function createApp(o: AppOptions): express.Express {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", o.trustProxy ?? 0);
  const limiter = o.limiter ?? new RateLimiter({ capacity: 10, refillPerSecond: 0.5 });

  app.use((_req, res, next) => {
    // RFC 6749 §5.1: responses carrying tokens must not be cached.
    res.set({ "Cache-Control": "no-store", Pragma: "no-cache", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" });
    next();
  });
  app.use(express.json({ limit: "4kb", strict: true }));

  const rateLimited = (req: Request, res: Response, next: NextFunction) => {
    const wait = limiter.take(req.ip ?? "unknown");
    if (wait > 0) {
      res.set("Retry-After", String(wait));
      throw new AuthError("rate_limited");
    }
    next();
  };

  app.post("/api/token", rateLimited, async (req, res) => {
    const body = bodyOf(req);
    const code = body.code;
    if (typeof code !== "string" || !CODE_RE.test(code)) throw new AuthError("invalid_request", "bad code");
    const codeVerifier = optional(body.code_verifier, VERIFIER_RE, "code_verifier");
    const nonce = optional(body.nonce, NONCE_RE, "nonce");
    const context = parseContext(body.context);

    const result = await o.broker.login(
      { code, ...(codeVerifier ? { codeVerifier } : {}), ...(nonce ? { nonce } : {}) },
      context,
    );
    res.json({
      session_token: result.session.token,
      token_type: "Bearer",
      expires_in: result.session.expiresIn,
      context: formatContext(context),
      ...(result.providerAccessToken
        ? {
            access_token: result.providerAccessToken.token,
            ...(result.providerAccessToken.expiresIn === undefined ? {} : { access_token_expires_in: result.providerAccessToken.expiresIn }),
          }
        : {}),
    });
  });

  if (o.broker.canRenew) {
    app.post("/api/session", rateLimited, async (req, res) => {
      const accessToken = bearer(req, "invalid_grant");
      const context = parseContext(bodyOf(req).context);
      const session = await o.broker.renew(accessToken, context);
      res.json({ session_token: session.token, token_type: "Bearer", expires_in: session.expiresIn, context: formatContext(context) });
    });
  }

  // Not even registered unless enabled; config.ts refuses to enable it in production.
  if (o.devLogin) {
    app.post("/api/dev-session", rateLimited, async (_req, res) => {
      const session = await o.broker.devLogin();
      res.json({ session_token: session.token, token_type: "Bearer", expires_in: session.expiresIn, context: "dev" });
    });
  }

  // Example of a protected resource: what any API or websocket handler does with the session.
  app.get("/api/me", async (req, res) => {
    const session: Session = await o.sessions.verify(bearer(req, "invalid_session"));
    res.json({
      user_id: session.userId,
      name: session.name,
      provider: session.provider,
      context: formatContext(session.context),
      expires_at: session.expiresAt,
    });
  });

  app.use((_req, res) => {
    res.status(404).json({ error: "not_found" });
  });

  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof AuthError) {
      const fields = { path: req.path, error: err.code, detail: err.detail };
      if (err.status >= 500) o.logger.warn("request_failed", fields);
      else o.logger.info("request_rejected", fields);
      if (err.status === 401) res.set("WWW-Authenticate", 'Bearer error="invalid_token"');
      res.status(err.status).json({ error: err.code });
      return;
    }
    // body-parser errors: malformed JSON, oversized body, wrong charset...
    if (isRecord(err) && typeof err.status === "number" && err.status >= 400 && err.status < 500) {
      res.status(err.status === 413 ? 413 : 400).json({ error: err.status === 413 ? "payload_too_large" : "invalid_request" });
      return;
    }
    // Unknown error: log only its class, a message could carry data we do not control.
    o.logger.warn("internal_error", { path: req.path, kind: err instanceof Error ? err.name : typeof err });
    res.status(500).json({ error: "internal_error" });
  });

  return app;
}

function bodyOf(req: Request): Record<string, unknown> {
  const body: unknown = req.body;
  if (!isRecord(body)) throw new AuthError("invalid_request", "body must be a JSON object");
  return body;
}

function optional(value: unknown, re: RegExp, name: string): string | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || !re.test(value)) throw new AuthError("invalid_request", `bad ${name}`);
  return value;
}

function bearer(req: Request, code: "invalid_grant" | "invalid_session"): string {
  const m = BEARER_RE.exec(req.get("authorization") ?? "");
  if (!m?.[1]) throw new AuthError(code, "missing bearer token");
  return m[1];
}
