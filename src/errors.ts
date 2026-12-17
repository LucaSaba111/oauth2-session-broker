// Errors that cross the HTTP boundary. The public code is the only thing the client sees;
// the detail stays in the server log and must never contain tokens or secrets.

export type AuthErrorCode =
  | "invalid_request" // malformed input (400)
  | "invalid_grant" // the provider rejected the code or token (401)
  | "invalid_session" // missing, forged, expired or unknown session token (401)
  | "forbidden" // authenticated but not allowed in the requested context (403)
  | "insufficient_scope" // the user did not grant a scope we need (403)
  | "rate_limited" // too many requests (429)
  | "provider_unavailable" // provider timeout, 5xx, 429 or unexpected response (503)
  | "server_misconfigured"; // never leaks which setting is wrong (500)

const STATUS: Record<AuthErrorCode, number> = {
  invalid_request: 400,
  invalid_grant: 401,
  invalid_session: 401,
  forbidden: 403,
  insufficient_scope: 403,
  rate_limited: 429,
  provider_unavailable: 503,
  server_misconfigured: 500,
};

export class AuthError extends Error {
  readonly code: AuthErrorCode;
  readonly status: number;
  /** Internal detail for logs only. */
  readonly detail: string;

  constructor(code: AuthErrorCode, detail: string = code) {
    super(code);
    this.name = "AuthError";
    this.code = code;
    this.status = STATUS[code];
    this.detail = detail;
  }
}
