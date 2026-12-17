// Generic OIDC provider against a local mock issuer (real HTTP: discovery, JWKS, token endpoint).
import { createHash, randomBytes } from "node:crypto";
import { type Server, createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { type CryptoKey, type JWK, SignJWT, exportJWK, generateKeyPair } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { OidcProvider, atHash } from "../src/providers/oidc.ts";

const CLIENT_ID = "broker-client";
const CLIENT_SECRET = "oidc-test-secret";
const REDIRECT = "http://localhost:5173/callback";

interface PendingCode {
  challenge: string;
  /** Builds the id_token for this code; tests override claims or the signing key. */
  idToken: (accessToken: string) => Promise<string>;
}

let server: Server;
let issuer: string;
let signingKey: CryptoKey;
let jwk: JWK;
const codes = new Map<string, PendingCode>();
let discoveryOverride: Record<string, unknown> | undefined;
let discoveryStatus = 200;
let tokenRequests: URLSearchParams[] = [];

beforeAll(async () => {
  const pair = await generateKeyPair("ES256");
  signingKey = pair.privateKey;
  jwk = { ...(await exportJWK(pair.publicKey)), kid: "issuer-key-1", alg: "ES256", use: "sig" };

  server = createServer((req, res) => {
    const send = (status: number, body: unknown) => {
      res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(body));
    };
    if (req.url === "/.well-known/openid-configuration") {
      send(discoveryStatus, { issuer, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks`, ...discoveryOverride });
      return;
    }
    if (req.url === "/jwks") {
      send(200, { keys: [jwk] });
      return;
    }
    if (req.url === "/token" && req.method === "POST") {
      let raw = "";
      req.on("data", (c: Buffer) => (raw += c.toString()));
      req.on("end", () => {
        const form = new URLSearchParams(raw);
        tokenRequests.push(form);
        const basic = `Basic ${Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")}`;
        if (req.headers.authorization !== basic) {
          send(401, { error: "invalid_client" });
          return;
        }
        const pending = codes.get(form.get("code") ?? "");
        codes.delete(form.get("code") ?? "");
        const verifier = form.get("code_verifier") ?? "";
        const challenge = createHash("sha256").update(verifier).digest("base64url");
        if (!pending || pending.challenge !== challenge || form.get("redirect_uri") !== REDIRECT) {
          send(400, { error: "invalid_grant" });
          return;
        }
        const accessToken = randomBytes(24).toString("base64url");
        void pending.idToken(accessToken).then((id_token) => {
          send(200, { access_token: accessToken, token_type: "Bearer", expires_in: 300, id_token });
        });
      });
      return;
    }
    send(404, {});
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  issuer = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

afterAll(() => new Promise<void>((resolve) => server.close(() => { resolve(); })));

beforeEach(() => {
  codes.clear();
  discoveryOverride = undefined;
  discoveryStatus = 200;
  tokenRequests = [];
});

function provider() {
  return new OidcProvider({ id: "corp", issuer, clientId: CLIENT_ID, clientSecret: CLIENT_SECRET, redirectUri: REDIRECT });
}

/** Simulates the browser side: PKCE pair + nonce, and registers the code at the mock issuer. */
function authorize(
  claims: Record<string, unknown> = {},
  opts: { key?: CryptoKey; alg?: string; kid?: string; secret?: Uint8Array } = {},
) {
  const verifier = randomBytes(32).toString("base64url");
  const nonce = randomBytes(16).toString("base64url");
  const code = randomBytes(16).toString("base64url");
  codes.set(code, {
    challenge: createHash("sha256").update(verifier).digest("base64url"),
    idToken: async (accessToken) => {
      const now = Math.floor(Date.now() / 1000);
      const alg = opts.alg ?? "ES256";
      const jwt = new SignJWT({
        iss: issuer,
        aud: CLIENT_ID,
        sub: "user-7f3a",
        nonce,
        name: "Ada Lovelace",
        groups: ["engineering", "admins"],
        at_hash: atHash(accessToken, alg === "HS256" ? "ES256" : alg),
        iat: now,
        exp: now + 300,
        ...claims,
      }).setProtectedHeader({ alg, kid: opts.kid ?? "issuer-key-1" });
      return jwt.sign(opts.secret ?? opts.key ?? signingKey);
    },
  });
  return { code, codeVerifier: verifier, nonce };
}

describe("OIDC provider", () => {
  it("exchanges the code with PKCE and returns the identity from a verified id_token", async () => {
    const login = await provider().exchangeCode(authorize());
    expect(login.identity).toEqual({ provider: "corp", subject: "user-7f3a", name: "Ada Lovelace", groups: ["engineering", "admins"] });
    const sent = tokenRequests[0]!;
    expect(sent.get("code_verifier")).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(sent.get("redirect_uri")).toBe(REDIRECT);
    expect(sent.get("client_secret")).toBeNull();
  });

  it("uses group claims for authorization", async () => {
    const p = provider();
    const login = await p.exchangeCode(authorize());
    await expect(p.isMember(login, "admins")).resolves.toBe(true);
    await expect(p.isMember(login, "finance")).resolves.toBe(false);
  });

  it("requires PKCE and a nonce", async () => {
    const { code, nonce, codeVerifier } = authorize();
    await expect(provider().exchangeCode({ code, nonce })).rejects.toMatchObject({ code: "invalid_request" });
    await expect(provider().exchangeCode({ code, codeVerifier })).rejects.toMatchObject({ code: "invalid_request" });
  });

  it("fails when the code_verifier does not match the challenge (stolen code)", async () => {
    const { code, nonce } = authorize();
    const wrong = randomBytes(32).toString("base64url");
    await expect(provider().exchangeCode({ code, nonce, codeVerifier: wrong })).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("rejects an id_token whose nonce belongs to another login (injection/replay)", async () => {
    const input = authorize();
    await expect(provider().exchangeCode({ ...input, nonce: randomBytes(16).toString("base64url") })).rejects.toMatchObject({
      code: "invalid_grant",
    });
  });

  it.each([
    ["wrong audience", { aud: "another-client" }],
    ["wrong issuer", { iss: "https://evil.example" }],
    ["expired", { exp: Math.floor(Date.now() / 1000) - 120 }],
    ["issued too long ago", { iat: Math.floor(Date.now() / 1000) - 3600 }],
    ["several audiences without azp", { aud: [CLIENT_ID, "other"] }],
    ["azp of another client", { azp: "other" }],
    ["at_hash of another access token", { at_hash: "AAAAAAAAAAAAAAAAAAAAAA" }],
    ["missing sub", { sub: undefined }],
  ])("rejects an id_token with %s", async (_label, claims) => {
    await expect(provider().exchangeCode(authorize(claims))).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("accepts several audiences when azp is this client", async () => {
    await expect(provider().exchangeCode(authorize({ aud: [CLIENT_ID, "api"], azp: CLIENT_ID }))).resolves.toBeDefined();
  });

  it("rejects an id_token signed by an attacker's key that reuses the issuer's kid", async () => {
    const attacker = await generateKeyPair("ES256");
    await expect(provider().exchangeCode(authorize({}, { key: attacker.privateKey }))).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("rejects an HS256 id_token signed with the client secret (algorithm confusion)", async () => {
    const input = authorize({}, { alg: "HS256", secret: new TextEncoder().encode(CLIENT_SECRET) });
    await expect(provider().exchangeCode(input)).rejects.toMatchObject({ code: "invalid_grant" });
  });

  it("refuses a discovery document that names another issuer (mix-up)", async () => {
    discoveryOverride = { issuer: "https://evil.example" };
    await expect(provider().exchangeCode(authorize())).rejects.toMatchObject({ code: "provider_unavailable" });
  });

  it("refuses insecure endpoints in discovery", async () => {
    discoveryOverride = { token_endpoint: "http://evil.example/token" };
    await expect(provider().exchangeCode(authorize())).rejects.toMatchObject({ code: "provider_unavailable" });
  });

  it("does not cache a failed discovery", async () => {
    const p = provider();
    discoveryStatus = 500;
    await expect(p.exchangeCode(authorize())).rejects.toMatchObject({ code: "provider_unavailable" });
    discoveryStatus = 200;
    await expect(p.exchangeCode(authorize())).resolves.toBeDefined();
  });

  it("refuses unsafe configuration", () => {
    const base = { id: "corp", issuer, clientId: CLIENT_ID, redirectUri: REDIRECT };
    expect(() => new OidcProvider({ ...base, issuer: "http://idp.example" })).toThrow(/https/);
    expect(() => new OidcProvider({ ...base, algorithms: ["HS256"] })).toThrow(/asymmetric/);
    expect(() => new OidcProvider({ ...base, algorithms: ["none"] })).toThrow(/asymmetric/);
    expect(() => new OidcProvider({ ...base, id: "dev" })).toThrow();
  });
});

describe("atHash", () => {
  it("matches the example in OIDC Core (A.3)", () => {
    // Access token and at_hash from the OpenID Connect Core 1.0 specification, Appendix A.3.
    expect(atHash("jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y", "RS256")).toBe("77QmUPtjPfzWtF2AnpK9RQ");
  });
});
