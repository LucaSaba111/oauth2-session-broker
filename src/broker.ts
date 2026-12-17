// The broker: provider identity in, app session out. Framework-free; app.ts is only HTTP glue.
// Every decision about *who* the user is comes from the provider; the client only chooses the
// context it wants, and that choice is checked here.
import { type Context, formatContext } from "./context.ts";
import { devIdentity } from "./devLogin.ts";
import { AuthError } from "./errors.ts";
import { type ProviderIdentity, userId } from "./identity.ts";
import type { Logger } from "./log.ts";
import type { CodeExchangeInput, IdentityProvider, ProviderLogin } from "./providers/types.ts";
import type { IssuedSession, SessionIssuer } from "./session.ts";

export interface BrokerOptions {
  provider: IdentityProvider;
  sessions: SessionIssuer;
  logger: Logger;
  devLogin: boolean;
  /** Accept "c:<id>" contexts, which the provider cannot verify. Off by default. */
  allowChannelContexts: boolean;
}

export interface LoginResult {
  session: IssuedSession;
  /** Only present when the provider requires the client to hold it (Discord SDK). */
  providerAccessToken?: { token: string; expiresIn?: number };
}

export class Broker {
  readonly #o: BrokerOptions;

  constructor(options: BrokerOptions) {
    this.#o = options;
  }

  get canRenew(): boolean {
    return this.#o.provider.identityFromAccessToken !== undefined;
  }

  /** Authorization-code login. */
  async login(input: CodeExchangeInput, context: Context): Promise<LoginResult> {
    this.#precheck(context);
    const login = await this.#o.provider.exchangeCode(input);
    await this.#authorize(login, context);
    const session = await this.#o.sessions.issue(login.identity, context);
    this.#audit("login", login.identity, context);
    if (!this.#o.provider.exposesAccessToken) return { session };
    return {
      session,
      providerAccessToken: {
        token: login.accessToken,
        ...(login.expiresIn === undefined ? {} : { expiresIn: login.expiresIn }),
      },
    };
  }

  /** New session from a provider access token the client already holds (reconnects, expiry). */
  async renew(accessToken: string, context: Context): Promise<IssuedSession> {
    const lookup = this.#o.provider.identityFromAccessToken?.bind(this.#o.provider);
    if (!lookup) throw new AuthError("invalid_request", "provider does not support renewal");
    this.#precheck(context);
    const { identity, scopes } = await lookup(accessToken);
    await this.#authorize({ identity, scopes, accessToken }, context);
    const session = await this.#o.sessions.issue(identity, context);
    this.#audit("renew", identity, context);
    return session;
  }

  async devLogin(): Promise<IssuedSession> {
    if (!this.#o.devLogin) throw new AuthError("forbidden", "dev login disabled");
    const identity = devIdentity();
    const context: Context = { kind: "dev" };
    const session = await this.#o.sessions.issue(identity, context);
    this.#audit("dev_login", identity, context);
    return session;
  }

  /** Checks that need no provider call: fail before spending a code or a provider request. */
  #precheck(context: Context): void {
    if (context.kind === "dev") throw new AuthError("forbidden", "provider users cannot enter the dev context");
    if (context.kind === "channel" && !this.#o.allowChannelContexts) {
      throw new AuthError("forbidden", "channel contexts are disabled");
    }
  }

  async #authorize(login: Pick<ProviderLogin, "identity" | "accessToken" | "scopes">, context: Context): Promise<void> {
    if (context.kind !== "group") return;
    if (!(await this.#o.provider.isMember(login, context.id))) {
      this.#o.logger.warn("authz_denied", { user: userId(login.identity), context: formatContext(context) });
      throw new AuthError("forbidden", "not a member of the requested group");
    }
  }

  #audit(event: string, identity: ProviderIdentity, context: Context): void {
    this.#o.logger.info(event, { user: userId(identity), context: formatContext(context) });
  }
}
