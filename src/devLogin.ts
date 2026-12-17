// Development login: a random identity without any provider, to test multi-user flows with
// several browser tabs. It can only produce sessions for the "dev" context, and the configuration
// refuses to start with it enabled in production (see config.ts).
import { randomBytes } from "node:crypto";
import type { ProviderIdentity } from "./identity.ts";

export function devIdentity(): ProviderIdentity {
  const id = randomBytes(12).toString("hex");
  return { provider: "dev", subject: id, name: `Dev ${id.slice(0, 4)}` };
}
