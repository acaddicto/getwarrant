# @getwarrant/issuer

The hosted issuer: holds principal consent, co-signs mandates, serves status and the revocation list, keeps the hash-chained ledger, routes confirms to the principal, and cascades revocation. One Supabase Edge Function plus a Postgres schema.

Production instance: `https://vvnvwrefyrrapjhmpajr.supabase.co/functions/v1/warrant` (project `warrant`, ap-south-1). `api.getwarrant.dev` will front it.

## Layout

```
supabase/migrations/0001_init.sql        schema warrant.*: roots, agent_keys, requests, mandates, ledger, confirmations, revocations
supabase/migrations/0002_passkeys.sql    passkeys, registration challenges
supabase/migrations/0003_hardening.sql   agent verification columns, atomic cap and status checks in append_ledger, rate limit counters
supabase/functions/warrant/index.ts      the API (routes listed at the top of the file)
site/consent.ts                          source of the consent and confirm page (one HTML string)
supabase/functions/warrant/deno.json     import map: @getwarrant/core pinned to a GitHub commit
supabase/functions/warrant/deno.local.json  same map but core from ../../../../core/src for local `deno check`
web/                                     the static site for getwarrant.dev (Cloudflare Pages output directory)
web/consent.html                         the consent page, exported by scripts/export-consent.ts with the issuer pinned
web/_redirects, web/_headers             /consent/<request_id> → the page; CSP, no framing, no caching of consent
web/account.html                         the principal dashboard: mandates, ledger, revoke, pending confirms, passkeys
web/index.html, web/404.html             placeholder landing page and not-found page
scripts/e2e.ts                           full Tripwise walk against a deployed instance (software-key principal)
scripts/consent-browser.ts               drives the real consent page in Chromium with a virtual passkey
```

## Setup (once per project)

1. Apply `0001_init.sql`.
2. Expose the schema to PostgREST: `alter role authenticator set pgrst.db_schemas = 'public, graphql_public, warrant'; notify pgrst, 'reload config'; notify pgrst, 'reload schema';` (the second notify matters; without it queries return empty until the cache refreshes). This role setting was lost in a Postgres upgrade in December 2026; adding `warrant` to the exposed schemas in the project's API settings is the durable way.
3. Set the function secret `WARRANT_ISSUER_SECRET` to 32 random bytes, base64url (`node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`). The issuer key pair is derived from it; rotating it changes the issuer `kid`. Optional: `WARRANT_ISSUER_DID`, `WARRANT_PUBLIC_BASE`, `WARRANT_CONSENT_BASE`; they default to the project's own host.
4. Seed at least one identity root. For development there is a `demo-wallet` root whose private key the e2e script derives from a fixed seed; remove it before anything real touches the instance:

```sql
insert into warrant.roots (id, kid, public_key, kind, max_level)
values ('demo-wallet', 'demo-wallet:signer-1', 'DjMMTKMkqRgLxEZGFJxLuNqF9Q2G6_iXil3RoIEiXus', 'device', 'high');
```

5. Deploy `supabase/functions/warrant` with `verify_jwt: false` (the function authenticates principals and agents itself).

## Run the walk-through

```
WARRANT_BASE=https://<ref>.supabase.co/functions/v1/warrant npx tsx scripts/e2e.ts
```

It registers two agents, files a request, approves it as a principal who lowers `per_txn`, registers a sub-mandate, has an airline verify and log a booking, trips a confirm on a hotel hold, answers it, checks spend, pulls the signed export, revokes, and confirms the verifier now denies. Every assertion is an API contract.

The passkey path is tested in a real browser:

```
WARRANT_BASE=https://<ref>.supabase.co/functions/v1/warrant npx tsx scripts/consent-browser.ts
```

It serves `web/consent.html` on localhost (or uses the host in `WARRANT_PAGE`), opens it in headless Chromium with a CDP virtual authenticator, signs in with `demo-wallet`, creates a passkey, lowers the cap, approves, and then has a counterparty verify the resulting ES256/WebAuthn hop 0 with the core verifier alone. Needs Playwright with a Chromium build.

## Auth model (v0.1)

| Caller | How |
| --- | --- |
| Principal | `Authorization: Warrant-Principal <root assertion token>`. The assertion is the login; its `aud` must be this issuer. |
| Agent | Signs each request body with a key registered at `POST /agents`. Anyone may register, but only a key the agent's domain publishes is marked verified (below). |
| Counterparty | No auth to post ledger records; the record must carry the acting agent's signature over the action hash and the verifier's signature over the record. |

## Agent verification

An agent identified as `did:web:<hostname>` proves it controls that hostname by publishing its keys at `https://<hostname>/.well-known/warrant-agent.json`:

```json
{ "did": "did:web:agents.example.com", "operator": "Example Inc.", "keys": [{ "kid": "did:web:agents.example.com#k1", "public_key": "<base64url Ed25519>" }] }
```

`POST /agents` fetches that document (https only, no redirects, 4 second limit) and marks the key verified when it is listed; the operator name then comes from the document, not from the caller. The consent page shows a verified agent by its domain and an unverified one with a warning and no name of its own. A key id that is already registered can only be given a different key by the domain. While the `demo-wallet` root is seeded, unverified agents may still file requests; once it is removed they are refused with `agent_unverified`.

## Counterparty keys

A counterparty registers the key it signs with at `POST /counterparties { id, kid, public_key }`. `api:<hostname>` identifiers are verified against `https://<hostname>/.well-known/warrant-counterparty.json` (`{ "id": "api:example.com", "keys": [{ "kid": "...", "public_key": "<base64url Ed25519>" }] }`); other schemes such as `iata:` stay unverified. Without the domain's word a name keeps the first key registered for it. The issuer refuses a ledger record not signed by a registered key of the counterparty it names, and a hosted `/verify` call for a counterparty that has a key must carry `auth: { kid, at, sig }` over `{ verify: <action hash>, counterparty, at }`. While the `demo-wallet` root is seeded unverified counterparties are accepted; once it is removed they are refused with `counterparty_unverified`.

Deploy with `npm run deploy` (needs `supabase login` once): it copies the core library next to the function and uploads this working tree, so nothing is fetched from GitHub. `deno.json` keeps a pinned GitHub import only as a fallback for other deploy methods.

The issuer records one allow per signed action in a tree (`409 replayed` on the second), a confirmation can be redeemed once (`POST /confirm/:ref/redeem`), and agents sign the token poll (`Warrant-Agent: <kid>:<unix seconds>:<sig over {poll, at}>`).

## Principal keys and the consent page

Principals sign with a passkey. `GET /consent/:request_id` serves the consent page: sign in with an identity root (the development root `demo-wallet` while nothing real is connected), create a passkey (`POST /passkeys/options`, `navigator.credentials.create`, `POST /passkeys`), review and narrow the terms, approve. `prepare` returns the WebAuthn `challenge` (base64url SHA-256 of the JCS payload) and the principal's credential ids; `approve` takes `{ sig: { alg: "ES256", value, webauthn: { authenticatorData, clientDataJSON } } }` and the issuer verifies origin, rp id, challenge and signature before co-signing. Confirm replies take the same shape.

`principal.key` is self-describing: `p256:<compressed point>` for passkeys, `key:<Ed25519 public key>` for software keys (scripts, tests). Counterparties need no directory for either.

Two notes from getting this working:

- P-256 signatures from authenticators are not low-S normalised, so the verifier accepts high-S values (`lowS: false`). With the library default about half of all passkey approvals fail with `principal signature does not verify`.
- The Supabase relay rewrites `text/html` responses from edge functions to `text/plain`, so the consent page cannot be served from `*.supabase.co`. It is hosted as a static site instead (below).

## Hosting the consent page (getwarrant.dev)

The rp id of a passkey is the hostname of the page that created it, so the production origin is permanent for everyone who registers one. That origin is `https://getwarrant.dev`, served from `web/` by Cloudflare Pages.

1. `npm run site` regenerates `web/consent.html` from `consent.ts` with the issuer pinned in a `warrant-issuer` meta tag (`WARRANT_BASE` overrides the production issuer). Commit the result; Pages serves the directory as it is, with no build command.
2. Cloudflare Pages project: production branch `main`, build command empty, output directory `packages/issuer/web`, custom domain `getwarrant.dev`.
3. Function secret `WARRANT_CONSENT_BASE=https://getwarrant.dev/consent`. The `consent_url` an agent receives then points there, and the rp id and expected WebAuthn origin follow from it, so `WARRANT_RP_ID`, `WARRANT_WEBAUTHN_ORIGIN` and `WARRANT_ALLOWED_ORIGINS` stay unset. Discovery (`/.well-known/warrant.json`) reports the values in effect under `webauthn`.

`_redirects` serves the page at `/consent/<request_id>`. `_headers` forbids framing (a consent page must not be embeddable), sets a CSP whose `connect-src` is the issuer host, and marks consent responses `no-store`. If the issuer moves (for example to `api.getwarrant.dev`), change `WARRANT_BASE` in the export and `connect-src` in `_headers` together.

A page with a pinned issuer ignores `?issuer=` unless it is running on localhost. Otherwise a crafted link could make the production origin, and the passkeys bound to it, sign challenges chosen by somebody else's issuer.

Test the site as Pages serves it:

```
npx wrangler pages dev web --port 8788
WARRANT_BASE=https://<ref>.supabase.co/functions/v1/warrant WARRANT_PAGE=http://localhost:8788 npx tsx scripts/consent-browser.ts
```

Localhost is accepted as a page origin only while the `demo-wallet` root is seeded.

## Dashboard

`/account` on the static site. Sign in, then: every mandate with its spend, terms, sub-agents and ledger; revoke; download the signed export; confirmations waiting for an answer; passkeys, with one per device and the option to add or remove them. A principal may hold several passkeys; the consent page signs with the one made in the current browser and offers to create one if the device has none.

## Not here yet

See `PENDING.md` at the repository root for everything unfinished.
