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
web/auth.html                            where a sign-in provider sends the browser back
web/index.html, web/404.html             landing page and not-found page
scripts/e2e.ts                           full Tripwise walk against a deployed instance (software-key principal)
scripts/consent-browser.ts               drives the real consent page in Chromium with a virtual passkey
```

## Setup (once per project)

1. Apply `0001_init.sql`.
2. Expose the `warrant` schema through the Data API: `supabase config push --project-ref <ref>` and answer yes to the **api** section only (`supabase/config.toml` lists the schemas; say no to auth and anything else it offers). This is the project's own API setting and survives Postgres upgrades. The older way, `alter role authenticator set pgrst.db_schemas = …`, was wiped by an upgrade in December 2026 and took the issuer down.
3. Set the function secret `WARRANT_ISSUER_SECRET` to 32 random bytes, base64url (`node -e "console.log(require('crypto').randomBytes(32).toString('base64url'))"`). The issuer key pair is derived from it (see Rotating the issuer key). Optional: `WARRANT_STATUS_TTL` (seconds a status may be cached, default 30), `WARRANT_ISSUER_DID`, `WARRANT_PUBLIC_BASE`, `WARRANT_CONSENT_BASE`; they default to the project's own host.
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

## Going to production

The issuer is in development mode for exactly as long as the `demo-wallet` row is in `warrant.roots`. In that mode anyone can sign in under any name, pages may be served from localhost, and agents and counterparties that have not proved their domain are accepted. To leave it:

1. **Add a real sign-in provider** (below) and sign in through it once to see that it works.
2. **Have each agent and counterparty publish its key** on its own domain, or approve the name by hand (below).
3. **Delete the demo root**: `delete from warrant.roots where id = 'demo-wallet';`. Its sessions stop working at once, and so do the scripts in this repository that sign in through it (`e2e`, `consent-browser`, everything in `demo/`); point those at a separate development project.

### Adding a sign-in provider

Any OpenID Connect provider that can return an id token straight to the browser works (Google, Microsoft Entra, Okta, Auth0). At the provider, register a web application with the redirect address `https://getwarrant.dev/auth` and the implicit id-token flow enabled, and copy its client id; no client secret is used. Then:

```sql
insert into warrant.roots (id, kid, public_key, kind, max_level, label, oidc)
values ('google', 'google:bridge-1', '', 'oidc', 'low', 'Google',
        '{"issuer": "https://accounts.google.com", "client_id": "<client id>"}');
```

The issuer fills in `public_key` itself (a key derived from its own secret, with which it vouches for sign-ins through that provider) and the pages show a "Continue with Google" button. `max_level` is what you are prepared to say the provider established: an email login is `low`, and by default counterparties refuse to let a `low` principal spend. Use `substantial` only for a provider that really checks who the person is (a company directory, a KYC service). Counterparties must add the root's public key from `GET /roots` to the roots they trust.

The flow: the page asks `POST /auth/oidc/start` for the provider's address and a one-time nonce, the provider returns an id token to `/auth` in the URL fragment, and `POST /auth/oidc` checks it (signature against the provider's keys, issuer, audience, expiry, nonce) and answers with a session. `npm run test:oidc` exercises that check offline against a made-up provider.

### Approving a counterparty name that has no domain

`api:<hostname>` names prove themselves. A name such as `iata:SQ` cannot, so in production it works only if you approve it:

```sql
insert into warrant.counterparty_keys (kid, counterparty, public_key, verified_at, verified_host, approved_by)
values ('<their key id>', 'iata:SQ', '<their base64url Ed25519 public key>', now(), 'operator', '<your name>');
```

### Rotating the issuer key

Set a new `WARRANT_ISSUER_SECRET`, set `WARRANT_ISSUER_KID` to a fragment not used before (`k2`), and add the old key to `WARRANT_ISSUER_RETIRED` as `k1:<old public key>` (comma separated if there are several; the public key is in the discovery document before you rotate). Mandates the old key co-signed keep verifying; statuses and new mandates are signed by the new key, and verifiers follow through the discovery document. Leaving the old key out of `WARRANT_ISSUER_RETIRED` disowns it and every mandate it signed. Bridged sign-in keys are derived from the secret too, so they change with it: counterparties have to pick up the new root keys from `GET /roots`, and mandates issued under the old root key stop verifying. Rotate when few long mandates are outstanding.

### A mandate the person writes themselves

A person does not have to wait for an agent to ask. On `/account`, **New mandate** takes the agent's address, what it may do, where, spend limits and a lifetime, and files `POST /requests/own` (`{ agent: { did }, draft }`, principal auth). Nothing is issued at that point: the person is sent to the same consent page, reads the terms back and signs with a passkey. The request is tied to its author, so nobody else can approve it. Outside development mode the agent must have a domain-verified key.

The agent has not asked for anything, so it is not polling. The person passes on the mandate id (`wrt_...`), which is not a secret, and the agent collects the token with `GET /mandates/:id/token`, signed the same way as the request poll (`Warrant-Agent: <kid>:<at>:<sig over {poll: id, at}>`), or `agent.collectMandate(id)` in Node. Only a key of the agent the mandate names gets an answer; anyone else gets 404, and a revoked mandate is not handed out.

### Usage and plans

The issuer counts, per counterparty and calendar month (UTC), every **verified action**: one ledger record it accepted for that counterparty, whether the counterparty verified locally and posted the record or asked the hosted verifier. Allow, confirm and deny each count once; a confirmed action is not counted a second time when it is carried out. Replayed attempts the issuer records itself, and dry runs (`record: false`), are not billable; signed dry runs are counted separately.

A counterparty reads its own count with `POST /counterparties/usage` (`{ id, kid, at, sig }`, `sig` over `{usage: id, at}`), or `verifier.usage()` in Node and `await verifier.usage()` in Python. Nothing is charged and nothing is refused for going over: the answer says `"billing": "none"`.

To look at it in a browser, `verifier.usageLink()` (Node) or `await verifier.usage_link()` (Python) returns a link to the usage page (`web/usage.html`, served at `/usage`; its address is `endpoints.usage_page` in the discovery document). The link carries the same signed request after the `#`, which a browser does not send to the web server; the page posts it to the issuer and removes it from the address bar. It works for five minutes and is read-only, and anyone holding it in that time sees the same numbers. The signing key itself is never typed into the page.

The monthly allowance is `WARRANT_FREE_ACTIONS` (default 1000). To put one counterparty on different terms:

```sql
insert into warrant.counterparty_plans (counterparty, plan, included, note)
values ('api:booking.com', 'pilot', 50000, 'design partner')
on conflict (counterparty) do update set plan = excluded.plan, included = excluded.included, note = excluded.note;
```

The operator's view of a month:

```sql
select counterparty, recorded, allowed, confirmed, denied, hosted, dry_runs
from warrant.usage where month = date_trunc('month', now())::date order by recorded desc;
```

### Watching it

`GET /health` answers 200 only when the database can be read. `.github/workflows/uptime.yml` asks every half hour and fails (which emails the repository owner) when the issuer or the site is down. A request that cannot reach the database is answered `503 unavailable`, never with an empty result.

## Auth model

| Caller | How |
| --- | --- |
| Principal | `Authorization: Warrant-Principal <session token>`. A session comes from a sign-in (`POST /auth/oidc`, or `POST /dev/assertion` in development), lasts an hour and ends with `POST /session/end` (`{ "everywhere": true }` ends all of the principal's sessions). A root assertion token issued directly by an accepted root is also accepted in place of a session. |
| Agent | Signs each request body with a key registered at `POST /agents`. Anyone may register, but only a key the agent's domain publishes is marked verified (below). |
| Counterparty | Signs its ledger records, hosted verification calls and hook registration with a key registered at `POST /counterparties`. |

## Agent verification

An agent identified as `did:web:<hostname>` proves it controls that hostname by publishing its keys at `https://<hostname>/.well-known/warrant-agent.json`:

```json
{ "did": "did:web:agents.example.com", "operator": "Example Inc.", "keys": [{ "kid": "did:web:agents.example.com#k1", "public_key": "<base64url Ed25519>" }] }
```

`POST /agents` fetches that document (https only, no redirects, 4 second limit) and marks the key verified when it is listed; the operator name then comes from the document, not from the caller. The consent page shows a verified agent by its domain and an unverified one with a warning and no name of its own. A key id that is already registered can only be given a different key by the domain. While the `demo-wallet` root is seeded, unverified agents may still file requests; once it is removed they are refused with `agent_unverified`.

The proof is read again once a day when the key is used. A key the domain has stopped publishing loses its verification immediately; if the domain cannot be reached the last answer stands for a week. In production `GET /agents/:did` lists only keys that are verified now.

## Counterparty keys

A counterparty registers the key it signs with at `POST /counterparties { id, kid, public_key }`. `api:<hostname>` identifiers are verified against `https://<hostname>/.well-known/warrant-counterparty.json` (`{ "id": "api:example.com", "keys": [{ "kid": "...", "public_key": "<base64url Ed25519>" }] }`); other schemes such as `iata:` stay unverified. Without the domain's word a name keeps the first key registered for it. The issuer refuses a ledger record not signed by a registered key of the counterparty it names, and a hosted `/verify` call for a counterparty that has a key must carry `auth: { kid, at, sig }` over `{ verify: <action hash>, counterparty, at }`. While the `demo-wallet` root is seeded unverified counterparties are accepted; once it is removed they are refused with `counterparty_unverified`.

**Revocation push.** A counterparty can ask to be told the moment a mandate is revoked: `POST /counterparties/hook { id, kid, url, at, sig }` with `sig` over `{ hook: url, id, at }`. The address must be https on a public hostname (for `api:<hostname>`, on that hostname or a subdomain). On revoke the issuer posts a signed `{ typ: "warrant/revocation", issuer, root, revoked, at, sig }` to every registered counterparty the mandate's scope covers, once, and notes the result in `warrant.counterparty_hooks`. In Node: `new Verifier({ …, revocationHook: "https://…" })` and mount `warrantExpress(verifier).revocations` there. In Python: `await verifier.set_revocation_hook(url)` and route the address to `verifier.accept_revocation(body)`.

Deploy with `npm run deploy` (needs `supabase login` once), or let `.github/workflows/deploy.yml` do it from the pushed commit once the repository has a `SUPABASE_ACCESS_TOKEN` secret: it copies the core library next to the function and uploads this working tree, so nothing is fetched from GitHub. `deno.json` keeps a pinned GitHub import only as a fallback for other deploy methods.

The issuer records one allow per signed action in a tree (`409 replayed` on the second, and writes a refusal record of its own so the principal sees the attempt), a confirmation can be redeemed once (`POST /confirm/:ref/redeem`), and agents sign the token poll (`Warrant-Agent: <kid>:<unix seconds>:<sig over {poll, at}>`).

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

`/account` on the static site. Sign in, then: every mandate with its spend, terms, sub-agents and ledger; revoke; download the signed export; confirmations waiting for an answer; passkeys, with one per device and the option to add or remove them. A principal may hold several passkeys; the consent page signs with the one made in the current browser and offers to create one if the device has none. A confirmation can be answered with any of them, so a lost device is recovered by signing in again and creating a passkey on the new one.

## Not here yet

See `PENDING.md` at the repository root for everything unfinished.
