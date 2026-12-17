// What the provider proved about the user. Nothing here ever comes from the client.

export interface ProviderIdentity {
  /** Provider id, e.g. "discord" or the configured OIDC provider name. */
  provider: string;
  /** Stable user id at the provider (`sub`, Discord snowflake). */
  subject: string;
  /** Display name, already sanitized. */
  name: string;
  /** Groups asserted by the provider in a signed token, if any (OIDC `groups` claim). */
  groups?: readonly string[];
}

/** App-wide user id. Subjects are only unique per provider, so the provider is part of the id. */
export function userId(identity: Pick<ProviderIdentity, "provider" | "subject">): string {
  return `${identity.provider}:${identity.subject}`;
}

const MAX_NAME_CHARS = 32;
// C0/C1 controls, zero-width characters and bidi overrides: they let a name hide or reorder text
// when it is shown to other users.
const UNSAFE_CHARS = /[\p{Cc}\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFEFF]/gu;

/** Normalizes a display name and cuts it on code points, not UTF-16 units. */
export function sanitizeName(raw: unknown, fallback = "User"): string {
  if (typeof raw !== "string") return fallback;
  const clean = raw.normalize("NFC").replace(UNSAFE_CHARS, "").replace(/\s+/gu, " ").trim();
  const cut = Array.from(clean).slice(0, MAX_NAME_CHARS).join("").trim();
  return cut === "" ? fallback : cut;
}
