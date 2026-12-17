// The "context" a session is valid for. In a Discord Activity this is where the activity runs:
// a guild (server) or a DM/group channel. With a generic OIDC provider a group plays the guild role.
//
//   "dev"        local development only, reachable only through the dev login
//   "g:<id>"     group/guild: the provider must confirm that the user is a member
//   "c:<id>"     channel: membership cannot be verified with the identify/guilds scopes,
//                so it is refused unless explicitly enabled
import { AuthError } from "./errors.ts";

export type Context = { kind: "dev" } | { kind: "group"; id: string } | { kind: "channel"; id: string };

const CONTEXT_RE = /^(?:dev|([gc]):([A-Za-z0-9_-]{1,64}))$/;

export function parseContext(raw: unknown): Context {
  if (typeof raw !== "string") throw new AuthError("invalid_request", "context missing");
  const m = CONTEXT_RE.exec(raw);
  if (!m) throw new AuthError("invalid_request", "context malformed");
  const [, kind, id] = m;
  if (kind === undefined || id === undefined) return { kind: "dev" };
  return kind === "g" ? { kind: "group", id } : { kind: "channel", id };
}

export function formatContext(ctx: Context): string {
  switch (ctx.kind) {
    case "dev":
      return "dev";
    case "group":
      return `g:${ctx.id}`;
    case "channel":
      return `c:${ctx.id}`;
  }
}
