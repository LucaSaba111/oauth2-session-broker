// Contract between the broker and an identity provider.
import type { ProviderIdentity } from "../identity.ts";

export interface CodeExchangeInput {
  code: string;
  /** PKCE verifier (RFC 7636). Required by providers that use PKCE. */
  codeVerifier?: string;
  /** OIDC nonce chosen by the client before the redirect. */
  nonce?: string;
}

export interface ProviderLogin {
  identity: ProviderIdentity;
  /** Provider access token. Kept server-side unless the provider must hand it to the client. */
  accessToken: string;
  /** Seconds until the access token expires, if the provider said so. */
  expiresIn?: number;
  /** Scopes actually granted (may be fewer than requested). */
  scopes: ReadonlySet<string>;
}

export interface IdentityProvider {
  readonly id: string;
  /**
   * True if the client needs the provider access token itself
   * (the Discord Embedded App SDK must call `authenticate` with it).
   */
  readonly exposesAccessToken: boolean;
  /** Exchanges an authorization code with the client secret and returns a verified identity. */
  exchangeCode(input: CodeExchangeInput): Promise<ProviderLogin>;
  /** Membership check used for "g:<id>" contexts. */
  isMember(login: Pick<ProviderLogin, "identity" | "accessToken" | "scopes">, groupId: string): Promise<boolean>;
  /** Re-validates an access token the client already holds (session renewal). Optional. */
  identityFromAccessToken?(accessToken: string): Promise<Pick<ProviderLogin, "identity" | "scopes">>;
}
