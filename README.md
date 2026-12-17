# oauth2-session-broker

Lato server di un login **OAuth 2.0 / OpenID Connect** fatto per bene, in TypeScript: lo scambio del codice di autorizzazione avviene sul server con il client secret, l'identità viene verificata presso il provider e poi trasformata in una **sessione applicativa propria**, firmata, breve e legata a un solo utente e a un solo contesto.

Il caso d'uso di partenza è una **Discord Activity** (app web dentro Discord, Embedded App SDK) multiplayer: il server deve sapere chi è davvero ogni giocatore e se fa parte del server Discord di cui chiede la stanza. Lo stesso broker funziona con un qualunque **IdP OpenID Connect** (Entra ID, Keycloak, Okta...): il provider è intercambiabile e quello OIDC generico è testato contro un issuer finto locale.

> Modulo estratto e rielaborato dall'autenticazione di un mio progetto personale (un gioco multiplayer su Discord). Rispetto all'originale è stato isolato, generalizzato e corretto: i difetti trovati sono elencati [più sotto](#cosa-è-cambiato-rispetto-al-codice-originale). Non affiliato a Discord. Nessun id, segreto o dato reale nel repository.

## Il flusso

```
 Client (iframe Discord)              Broker (questo progetto)                  Discord
        │                                       │                                  │
        │ sdk.commands.authorize() ─────────────┼────────────────────────────────► │
        │ ◄──────────────────────── code ───────┼───────────────────────────────── │
        │                                       │                                  │
        │ POST /api/token {code, context} ────► │ POST /oauth2/token               │
        │                                       │   Basic(client_id:secret) ─────► │
        │                                       │ ◄── access_token (+refresh) ──── │  refresh scartato
        │                                       │ GET /oauth2/@me ───────────────► │  app giusta? scope?
        │                                       │ GET /users/@me/guilds ─────────► │  membro del server?
        │ ◄── session_token (15 min, HS256)  ── │                                  │
        │     access_token (serve all'SDK)      │                                  │
        │                                       │                                  │
        │ WebSocket / API con session_token ──► │ verifyFor(token, context)        │  nessuna chiamata
        │                                       │   firma, kid, typ, iss, aud,     │  a Discord
        │                                       │   exp, contesto                  │
```

L'identità non arriva mai dal client: id e nome sono quelli restituiti da Discord, e qualunque `user_id` o `name` inviato nel corpo della richiesta viene ignorato (c'è un test). Il client sceglie solo il **contesto** in cui vuole entrare, e quella scelta viene verificata:

| Contesto | Significato | Regola |
|---|---|---|
| `g:<id>` | server Discord (o gruppo OIDC) | il provider deve confermare l'appartenenza |
| `c:<id>` | canale DM/gruppo | non verificabile con gli scope `identify`/`guilds`: **rifiutato** salvo `ALLOW_CHANNEL_CONTEXTS=1` |
| `dev` | sviluppo locale | solo tramite il login di sviluppo, che in produzione non può essere attivato |

## Uso

```bash
npm ci
cp .env.example .env          # e compilare; .env è in .gitignore
node --env-file=.env src/server.ts
```

Node ≥ 22.18 esegue direttamente TypeScript, senza build.

| Endpoint | Input | Output |
|---|---|---|
| `POST /api/token` | `{ code, context, code_verifier?, nonce? }` | `session_token`, `expires_in` e, solo per Discord, `access_token` |
| `POST /api/session` | `Authorization: Bearer <access token Discord>`, `{ context }` | nuova `session_token` (rinnovo e riconnessioni) |
| `POST /api/dev-session` | — | sessione `dev`; la rotta **non esiste** se `ALLOW_DEV_LOGIN` non è `1` |
| `GET /api/me` | `Authorization: Bearer <session_token>` | esempio di risorsa protetta |

Lato server di gioco (WebSocket, Colyseus o altro) basta una riga per autenticare l'ingresso:

```ts
const session = await sessions.verifyFor(token, options.context); // AuthError 401/403 altrimenti
// session.userId = "discord:<id>", session.name, session.context
```

Lato client, nella Activity:

```ts
const { code } = await sdk.commands.authorize({ client_id, response_type: "code", prompt: "none", scope: ["identify", "guilds"] });
const context = sdk.guildId ? `g:${sdk.guildId}` : `c:${sdk.channelId}`;
const r = await fetch("/api/token", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ code, context }) });
const { access_token, session_token } = await r.json();
await sdk.commands.authenticate({ access_token });   // richiesto dall'SDK
// da qui in poi verso il proprio server si usa solo session_token
```

## Scelte di sicurezza

| Rischio | Contromisura |
|---|---|
| Client secret esposto | resta sul server, inviato solo come HTTP Basic al token endpoint (mai in URL, risposte o log; test dedicati) |
| **Token substitution**: un token Discord valido ma emesso a un'*altra* applicazione usato per entrare come quell'utente | `GET /oauth2/@me` e controllo che `application.id` sia il nostro client id |
| Refresh token rubato dal client | non lascia mai il server: viene scartato subito dopo lo scambio |
| Ingresso nella stanza di un server Discord altrui indicandone l'id | appartenenza verificata con `/users/@me/guilds`; il contesto viene scritto nella sessione e ricontrollato a ogni ingresso (`verifyFor`) |
| Sessione falsificata, `alg: none`, chiave sbagliata | JWT HS256 verificato con `jose`, algoritmo fissato dal verificatore, `kid` cercato in un key ring, chiavi ≥ 32 byte |
| Token confusion (un altro JWT firmato con la stessa chiave usato come sessione) | header `typ: app-session+jwt` obbligatorio, più `iss` e `aud` |
| Sessione rubata | durata 15 minuti (max 1 ora), legata a un contesto; il rinnovo richiede di nuovo il provider |
| Rotazione delle chiavi | `SESSION_KEYS=nuova:...,vecchia:...`: firma con la prima, accetta le altre finché non vengono tolte |
| Login di sviluppo dimenticato acceso in produzione | il server **non parte** con `ALLOW_DEV_LOGIN=1` e `NODE_ENV=production`; le sessioni `dev` valgono solo nel contesto `dev` e vengono rifiutate dove il login di sviluppo è spento |
| Cache dei token: crescita illimitata, token in chiaro in memoria, avvelenamento | LRU con limite di voci e TTL, chiavi SHA-256 del token separate per namespace, TTL mai oltre la scadenza del token, **errori mai in cache**, richieste concorrenti unificate in una sola chiamata |
| Abuso dell'endpoint di scambio (e rate limit di Discord consumato a nome dell'app) | token bucket per client, a sua volta con memoria limitata; `TRUST_PROXY` per leggere l'IP giusto dietro reverse proxy |
| Input ostili | corpo JSON ≤ 4 KB, `code` ≤ 512 caratteri stampabili, `code_verifier` secondo RFC 7636, contesto da regex; tutto rifiutato con 400 **prima** di chiamare il provider |
| Provider lento o guasto | timeout di 5 s, risposta ≤ 256 KB, niente redirect; 429/5xx diventano 503 (non "token non valido") e non vengono memorizzati |
| Messaggi d'errore che rivelano dettagli | al client solo un codice (`invalid_grant`, `forbidden`...); il dettaglio va nel log |
| Token nei log | logger strutturato che oscura ogni campo dal nome sospetto (`token`, `secret`, `code`...); un test verifica che codice, token, secret e refresh non compaiano mai nell'output |
| Nomi visualizzati con caratteri di controllo o bidi override | normalizzazione NFC, rimozione di controlli, zero-width e override, taglio a 32 code point |
| Risposte con token in cache intermedie | `Cache-Control: no-store` (RFC 6749 §5.1), `nosniff`, `Referrer-Policy: no-referrer` |

CSRF: le sessioni viaggiano in header `Authorization`, non in cookie, e gli endpoint accettano solo JSON; un form cross-site non ha quindi nulla da sfruttare.

## Cosa è cambiato rispetto al codice originale

1. **Token di altre applicazioni accettati.** L'originale validava il token del client chiamando `/users/@me`, che risponde a qualunque token Discord con scope `identify`, di qualunque applicazione. Chi controlla un'altra app Discord poteva entrare come i suoi utenti. Ora il token viene validato con `/oauth2/@me` e deve appartenere al nostro client id.
2. **Access token del provider usato come credenziale di sessione.** Il client mandava il token Discord a ogni ingresso nel WebSocket. Ora riceve una sessione applicativa breve e legata al contesto; il token Discord serve solo all'SDK e al rinnovo.
3. **Cache senza limiti con il token in chiaro come chiave.** Due `Map` indicizzate dal token grezzo, le voci scadute non venivano mai rimosse (crescita illimitata), TTL fisso anche oltre la scadenza del token. Ora: LRU limitata, chiavi hash, TTL ≤ scadenza, nessuna richiesta duplicata in parallelo.
4. **Errori del provider classificati male.** Un 429 o 5xx di Discord su `/users/@me` diventava "token rifiutato" (401); al contrario un token revocato durante il controllo dei server diventava 503. Ora 400/401/403 → `invalid_grant`, il resto → `provider_unavailable`.
5. **Nessun timeout né limite sulle risposte del provider**: una chiamata lenta teneva appese le connessioni.
6. **Nessun rate limit su `/api/token`**, che fa da proxy verso Discord.
7. **Login di sviluppo** protetto solo da una variabile d'ambiente: nessun blocco in produzione.
8. **Contesti canale accettati senza verifica**: erano consapevolmente aperti; ora sono chiusi per default e l'apertura è esplicita.
9. **Dettagli interni nelle risposte** (messaggi di Discord, nomi delle variabili d'ambiente mancanti).
10. **Nome visualizzato** tagliato con `slice` (spezzava le emoji) e senza filtro dei caratteri bidi/controllo.
11. Scope effettivamente concessi non controllati; `user.id` accettato di qualunque lunghezza.

## Dallo stesso design a OpenID Connect

Discord usa OAuth 2.0 "puro": l'access token è opaco e l'unico modo per sapere chi è l'utente è chiedere all'API. Con un IdP OIDC l'identità arriva in un **id_token** firmato, che si verifica localmente. [`providers/oidc.ts`](src/providers/oidc.ts) implementa la stessa interfaccia così:

| Aspetto | Discord Activity | OpenID Connect (`OidcProvider`) |
|---|---|---|
| Prova dell'identità | chiamata a `/oauth2/@me` | `id_token` verificato con la JWKS dell'issuer (`jose`), algoritmi asimmetrici in allow-list |
| Configurazione | URL fissi | discovery `/.well-known/openid-configuration`, con `issuer` che deve coincidere (protezione *mix-up*), endpoint solo HTTPS |
| Audience | `application.id` del token | `aud` contiene il client id; con più audience `azp` obbligatorio e uguale al client id |
| Freschezza | `expires` del token | `exp`, `iat` non più vecchio di 5 minuti, tolleranza di clock |
| Legame con la richiesta | il codice arriva via RPC dentro il client Discord, senza redirect | `nonce` generato dal client prima del redirect e confrontato con quello nell'`id_token` |
| Codice intercettato | non c'è redirect da intercettare | **PKCE** obbligatorio (`code_verifier` inviato dal broker, S256); `redirect_uri` fissato in configurazione, mai preso dal client |
| Access token | consegnato al client (lo richiede l'SDK) | `at_hash` verificato se presente; il token **non** viene consegnato al client |
| Autorizzazione | appartenenza al server Discord | claim `groups` (configurabile, es. `roles`) dentro l'id_token firmato |

`state` non è gestito dal broker perché è un controllo del browser: è il client che, al ritorno dal redirect, verifica che lo `state` ricevuto sia quello che ha generato (anti-CSRF del redirect). Il broker verifica invece `nonce` e PKCE, che legano codice e id_token alla stessa transazione. In un'app web classica con sessione a cookie il broker diventerebbe un *Backend for Frontend* e conserverebbe lui `state`, `nonce` e `code_verifier` in un cookie cifrato.

I test OIDC avviano un issuer finto su `127.0.0.1` (discovery, JWKS, token endpoint con verifica PKCE) e provano: nonce sbagliato, audience e issuer sbagliati, token scaduto o troppo vecchio, `azp` mancante o errato, `at_hash` non corrispondente, firma con una chiave dell'attaccante che riusa il `kid` dell'issuer, HS256 firmato con il client secret (*algorithm confusion*), discovery con issuer diverso o endpoint HTTP, `code_verifier` errato. Il calcolo di `at_hash` è verificato con il vettore d'esempio della specifica (OIDC Core, A.3).

## Limiti noti

- **Revoca**: le sessioni non sono revocabili prima della scadenza; il `jti` permette di aggiungere una deny-list, qui non implementata. La durata breve limita il danno.
- **HS256** va bene finché chi emette e chi verifica è lo stesso servizio. Con più servizi che verificano, meglio ES256 con JWKS pubblicata, così nessuno oltre all'emittente può firmare.
- Cache e rate limiter sono **in memoria, per processo**: con più istanze servono uno store condiviso (es. Redis) e un limite anche per utente.
- Il rinnovo OIDC tramite refresh token non è implementato: il provider OIDC espone solo il login.
- La revoca di un token Discord viene vista al più dopo il TTL della cache (5 minuti).

## Test

```bash
npm ci
npm run check     # tsc --noEmit (strict) + eslint (strictTypeChecked) + vitest
```

101 test: cache e rate limiter, token di sessione (manomissione, `alg: none`, chiave e `kid` sbagliati, scadenza, issuer/audience, `typ`, rotazione, sessioni dev), provider Discord con `fetch` finto (scambio, scope, errori e timeout, risposte enormi o malformate, token di altre app, cache: avvelenamento, isolamento tra utenti, errori non memorizzati, limite di dimensione, TTL ≤ scadenza), provider OIDC contro issuer locale, e test HTTP end-to-end (input ostili, 413, rate limit, login dev, assenza di segreti nelle risposte e nei log).

## Struttura

```
src/
  server.ts            avvio (configurazione → provider → broker → Express)
  config.ts            variabili d'ambiente, fail-closed
  app.ts               rotte HTTP, validazione input, rate limit, mappatura errori
  broker.ts            login, rinnovo, login dev, autorizzazione sul contesto
  session.ts           emissione e verifica delle sessioni (JWT HS256, key ring)
  context.ts           contesti dev / g:<id> / c:<id>
  providers/
    types.ts           interfaccia IdentityProvider
    discord.ts         Discord OAuth 2.0 (code exchange, /oauth2/@me, guild)
    oidc.ts            OpenID Connect generico (discovery, JWKS, PKCE, nonce, at_hash)
  cache.ts             LRU con TTL e de-duplicazione delle richieste
  ratelimit.ts         token bucket per client
  http.ts              chiamate al provider con timeout e limite di dimensione
  identity.ts          identità e pulizia del nome visualizzato
  log.ts               logger JSON con oscuramento dei campi sensibili
  devLogin.ts          identità casuale per lo sviluppo
test/                  vitest
```

## Licenza

MIT
