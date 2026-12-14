# Warrant: pending tasks

Last updated 14 December 2026. Everything known to be unfinished, unsafe or undecided is listed here. If something is fixed, it moves to the last section with the date.

## Waiting on Ashan

| # | Task | Why it is blocked |
| --- | --- | --- |
| 1 | Approve each commit and push | Everything up to 9 Dec is in `main`. Later work is committed only when you say so. |
| 2 | Decide the Supabase plan | The free project pauses after about a week idle and takes the issuer down with it. It was found paused on 7 Dec and restored. |
| 3 | Try the flow with a real Touch ID passkey | Every browser test so far used a virtual authenticator. `npm run live` in `demo/` now opens the pages on `https://getwarrant.dev`. |
| 4 | Decide whether Cloudflare Web Analytics stays on | Cloudflare adds its analytics script to the pages. The site's content policy blocks it, so it does nothing except log an error in the browser console. Turn it off in the Pages project settings, or say so and the policy can allow it on the landing page only. |

## Not fixed: security and protocol

Ordered by how much damage each could do.

1. **No real identity root.** The only root is `demo-wallet`, where anyone types any name and becomes that person. Every claim about "a verified human" rests on this. Needs one real provider wired in (an OIDC login, Persona, Stripe Identity or a government wallet) and the `demo-wallet` row deleted. Deleting that row also switches off the other development allowances: localhost as a page origin, and requests from unverified agents and counterparties.
2. **Counterparty names without a domain cannot be verified.** `api:<hostname>` counterparties can now prove their key through their domain, but `iata:SQ` and similar have nothing to check against, so in development the name goes to whoever registers it first and in production it is refused. Needs a registry or an operator-approved list for those schemes.
3. **Verification is checked once.** An agent's or counterparty's domain proof is read when the key is registered and never again, so a key the domain later withdraws stays verified. Needs periodic re-checks and an expiry. Only plain hostnames can be verified; ports, paths and other DID methods cannot.
4. **Revocation takes up to 30 seconds to reach a counterparty that verifies locally.** That is the status cache lifetime. The issuer refuses to record an allow on a revoked mandate, so the gap only lets through actions that are never ledgered. Needs a push channel to counterparties.
5. **Sign-in is a one-hour bearer token** kept in the tab's session storage, with no way to end a session early.
6. **Lost passkey.** A confirmation must be signed by the passkey that signed the mandate. If that device is gone the principal can still sign in and revoke, but cannot confirm. There is no recovery or re-binding of a mandate to a new key.
7. **Rate limits are basic.** Fixed one-minute windows per client address on agent and counterparty registration, mandate requests, the demo sign-in and the hosted verifier. Nothing on ledger posting or status reads, and the limiter lets requests through if its counter is unavailable.
8. **One issuer key, no rotation.** The issuer's signing key is derived from a single secret. Changing it changes the key id and nothing describes how verifiers follow a rotation.
9. **Refused replays leave no trace.** A replayed action is refused but not written to the ledger, so the principal cannot see that someone tried.
10. **The Python package cannot verify locally.** It relies on the issuer's hosted verifier, so a Python counterparty trusts the issuer's decision.

## Not fixed: product gaps

- **No notification when a confirmation is waiting.** The dashboard shows pending confirms and refreshes every 15 seconds while open; nothing reaches the principal otherwise. Needs email or push, which needs a provider.
- **Dashboard limits.** Demo-wallet sign-in only, the ledger view stops at 200 records, and there is no search or paging beyond the outcome filter.
- **The demo agents show as "Unverified agent".** They use `did:web:agents.tripwise.com`, a domain this project does not control, so they cannot publish the proof. Now that `getwarrant.dev` exists, the demo should use an agent under it (for example `did:web:demo-agent.getwarrant.dev`, which needs that subdomain attached to a Pages site) and publish `/.well-known/warrant-agent.json` there.
- **The spec is partly behind the code.** `SPEC.md` now covers key proofs, replay, issuer refusals and the signed poll, but not the confirm page or a principal holding several passkeys. The Claude Docs copy of the spec has not been updated to match.
- **Nothing is published.** The packages are not on npm. `@getwarrant/node` has no README of its own.
- **MCP is stdio only in the example.** `guardTool` works with any transport, but the example and its test use stdio; a remote (HTTP) MCP server example is not written.

## Not fixed: operations

- **Deploys are run from a laptop.** `npm run deploy` in `packages/issuer` uploads the working tree with the Supabase CLI, uncommitted changes included. Needs to move into CI, deploying from a commit.
- **Wire format changed without a version bump.** Action signatures now cover the counterparty, which older clients do not produce. Nothing outside this repo uses the protocol yet; the spec version should move to 0.2 before anything is published.
- **CI covers only the offline checks.** It builds and unit-tests the packages and type-checks the issuer and demo on every push. The checks that need the live issuer (`scripts/e2e.ts`, `scripts/consent-browser.ts`, `demo/race.ts`, `demo/mcp.ts`, `demo/live.ts`) are still run by hand because they write to the production database.
- **The database setting that exposes the `warrant` schema does not survive a Postgres upgrade.** Supabase upgraded the database between 9 and 14 Dec and the `authenticator` role setting was gone afterwards, so every issuer query failed (`Invalid schema: warrant`) until it was set again by hand. Needs the schema added under the project's API settings (Data API, exposed schemas), which Supabase keeps across upgrades, and an uptime check on the issuer so an outage is noticed.
- **The issuer answers with empty results when its database is unreachable.** During that outage `/roots` returned an empty list and the discovery document reported development mode off, instead of an error. Read failures should surface as `503`.
- **Test data in the production database.** Dozens of revoked demo mandates and passkeys from virtual test authenticators, including one under the name `ashan` that blocked a real sign-in on 7 Dec. Stale passkeys can be removed from the dashboard; the rest needs a cleanup or a separate test project.
- **Build leftovers are committed.** `demo/__pycache__`, `packages/python/**/__pycache__` and `packages/python/warrant_fastapi.egg-info` are tracked in git. They are now ignored for new files but the tracked copies have not been removed.

## Not started: go to market

- Pick the first audience. The suggestion on the table is people running MCP servers: "human-signed spending limits for tool calls" can be adopted by one developer alone.
- Express a Warrant mandate in the formats that are gaining ground (Google's AP2, the OAuth-based agent authorization work), so Warrant can be a neutral verifier and not a competing format.
- Show the prototype and demo to ten people building agents.
- Check the trademark position on the name before it is attached to anything public.

## Fixed on 7 December 2026

- Consent page prepared as a static site for Cloudflare Pages, with the issuer pinned so a link cannot redirect the page to someone else's issuer, and headers that forbid framing.
- Confirm screen: a principal can answer a confirmation with their passkey.
- Principal dashboard at `/account`: mandates, spend, ledger, sub-agents, revoke, signed export, pending confirmations, passkey list with add and remove.
- Stuck with no passkey: a person whose passkey lives on another device can now create one on the device in front of them, from the consent page or the dashboard.
- Agent verification: a `did:web` agent proves control of its domain by publishing its key at `/.well-known/warrant-agent.json`. Unverified agents are labelled as such on the consent page and are refused outright once the demo root is removed.
- Agent key takeover: registering a different key for an existing key id is refused unless the domain publishes the new key.
- Spending caps under concurrency: the total is now enforced inside the database under a lock. Eight simultaneous $300 spends against a $1,000 total leave exactly $900 spent.
- Recording after revocation: the issuer refuses to record an allow on a mandate that is revoked or expired, and a confirmation can no longer be allowed past the total.
- Declining someone else's prepared request is refused.
- Rate limits on the open endpoints.
- `npm run live` in `demo/`: a hands-on walk-through where you are the principal.

## Fixed on 8 December 2026

- Replayed actions: the issuer records one allow per signed action in a mandate and refuses a second as `replayed`.
- Confirmations are single use: a confirmed action can be carried out once, on both the hosted and the local verifier.
- Counterparty keys: counterparties register a signing key, `api:<hostname>` names are verified through their domain, and the issuer refuses ledger records and hosted verification calls not signed by the named counterparty.
- Token poll: only the agent that asked for a mandate can collect it, with a signed poll.
- Local verifiers check where a passkey signature was made, against the origins the issuer publishes.
- `SPEC.md` describes all of the above, plus agent proofs and the issuer refusing a record.

## Fixed on 9 December 2026

- MCP example: `demo/mcp-server.ts` is an MCP server whose tools need a mandate, and `npm run mcp` exercises it end to end. `toolErrorResult` turns a refusal into a result the calling model can read.
- Dashboard: a single sub-agent can be revoked without revoking the mandate, and the ledger can be filtered by outcome.
- Landing page written (what a mandate is, the three verdicts, code for MCP, Express, FastAPI and the agent side).
- CI workflow written.
- A refusal by the issuer (`replayed`, `over_limit`, `revoked`) now carries a plain reason to the agent.
- Action signatures are bound to the counterparty: an agent signs the action hash together with the identifier of the service it is calling, so a signed action cannot be verified or recorded anywhere else. Core, Node, the issuer, the spec and the conformance vectors all changed.
- Deploys come from source: `npm run deploy` bundles the core library with the function, so the issuer no longer depends on a GitHub commit or on a retyped copy.

## Done on 14 December 2026

- `getwarrant.dev` bought (by Ashan, at Cloudflare) and live. The Cloudflare Pages project `getwarrant` builds from `main` (no build command, output `packages/issuer/web`) and redeploys on every push. Cloudflare's GitHub app has access to this repository only.
- The issuer's consent links point at `https://getwarrant.dev/consent`, and passkeys bind to `getwarrant.dev`.
- Passkey flow verified on the real domain with a scripted browser: consent, confirm, dashboard, sub-agent revoke and revoke.
- `npm run live` uses the hosted site by default.
- Issuer outage found and fixed (see operations).
