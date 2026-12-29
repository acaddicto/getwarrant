# Warrant: pending tasks

Last updated 15 December 2026. Everything known to be unfinished, unsafe or undecided is listed here. If something is fixed, it moves to the last sections with the date.

## What stands between this and real money

The code for a production issuer is written and deployed. The hosted issuer is still in development mode, because switching it over needs four things only Ashan can supply or decide (items 1 to 4 below), and because nothing here has been reviewed by anyone outside the project (item 5).

## Waiting on Ashan

| # | Task | Why it is blocked |
| --- | --- | --- |
| 1 | Choose and connect a provider that checks who the person is | Google sign-in is connected (15 Dec) but only proves an email address: assurance `low`, so counterparties refuse spending from it by default. Spending needs a KYC service (Stripe Identity, Persona; paid per check, needs a business account) or a company directory (Okta, Entra). Also for Google: the consent screen is in "Testing", so only listed test users (currently one) can sign in; publishing it for everyone is a button on the Audience page of the Google Cloud project `Warrant` (`numeric-citron-517719-f8`). |
| 2 | Decide where development happens once production is real | Deleting the `demo-wallet` root is the switch that ends development mode. Every demo and live test in this repository signs in through it, so they need a second Supabase project (the free tier allows two) before the row is deleted from this one. |
| 3 | Allow the test data to be deleted from the production database | Dozens of revoked demo mandates, test passkeys and ledger records, about 35 revocations. Nothing was deleted without a yes. |
| 4 | Decide the Supabase plan | The free project pauses after a week without activity. The new uptime check calls the issuer every half hour, which should keep it awake, but the free tier has no backups and no uptime commitment. Money should not sit on it. |
| 5 | Get an outside security review, and legal advice on what a signed mandate means | Every check so far was written and run by the same hands that wrote the code. The spec's open question on liability wording is still open, and the name has not been checked for trademark conflicts. |
| 6 | Add the `SUPABASE_ACCESS_TOKEN` secret to the GitHub repository | `.github/workflows/deploy.yml` deploys the issuer from the pushed commit, but only once that secret exists (Supabase dashboard, Account, Access tokens). Until then deploys still come from a laptop with `npm run deploy`. |
| 7 | Approve each commit and push | Everything up to `b3a47dd` (15 Dec, protocol v0.2) is in `main` and live on `getwarrant.dev`. Cloudflare's first build of that commit failed with an internal error on its side and passed on retry. |
| 8 | Confirm with a real Touch ID passkey | Creating a passkey and approving a mandate with real Touch ID passed on 20 Dec. Answering a confirmation with it has not been tried; it needs `npm run live` in `demo/` with the demo-wallet sign-in. |
| 9 | Decide whether Cloudflare Web Analytics stays on | Cloudflare adds its analytics script to the pages. The site's content policy blocks it, so it does nothing except log an error in the browser console. |

## Not fixed: security and protocol

Ordered by how much damage each could do.

1. **Development mode is still on.** The only sign-in is `demo-wallet`, where anyone types any name and becomes that person. See items 1 and 2 above. While it is on, localhost may host the pages and unverified agents and counterparties are accepted.
2. **A bridged sign-in provider makes the issuer the witness.** When the issuer signs people in through Google or a KYC service, it vouches for that sign-in with a key of its own. A counterparty then trusts the issuer's word that the sign-in happened, and a compromised issuer could invent principals (it still could not sign for an existing one). Roots that sign their own assertions (a government wallet) do not have this weakness; none is wired in.
3. **A Google-signed-in principal has approved and revoked, but never confirmed or spent.** On 20 Dec, on `getwarrant.dev`: sign-in through Google, a passkey made with real Touch ID, a mandate approved with it, a sub-mandate handed on, and both revoked from the dashboard. The demo airline and hotel refused every booking (`root google not trusted` locally, `assurance low below required substantial` through the hosted verifier), which is the designed result. So the confirm step, a successful spend and a refusal *because of* revocation have not been seen for a Google-rooted mandate; they need a counterparty that trusts the `google` root and accepts `low`, or a provider at a higher level.
4. **The session is a bearer token in the tab's session storage.** It now lasts an hour and can be ended, here or everywhere, but script running on the page could read it. The pages allow inline script (their own); moving the script to files and tightening the policy would close that. A session alone cannot approve or confirm anything; that takes a passkey.
5. **Passkey recovery rests on the sign-in.** A confirmation can now be answered with any passkey the principal holds, and a new passkey can be added after signing in. So whoever can sign in as the principal can add a passkey and confirm. That is only as strong as the identity provider. Not tested with a second device; the browser test answers with the passkey that signed the mandate.
6. **Revocation push is sent once and was only seen arriving at a page that refuses it.** The issuer posted the signed notice to the registered address when a mandate was revoked (it was answered 405 by this project's own site, standing in for a counterparty). The receiving side is covered by unit tests in Node and Python, not by a real counterparty endpoint. There is no retry; a missed push costs up to 30 seconds, as before.
7. **Only plain hostnames can be verified.** `did:web` with a port or path, and other DID methods, cannot prove themselves. Names with no domain (`iata:SQ`) rely on the operator approving them by hand.
8. **Rate limits are per client address and fixed-window.** They now cover every open endpoint and refuse when the counter is unavailable, but there is no limit per key or per mandate, and many addresses can still be used at once.
9. **Rotating the issuer key also changes the keys of bridged sign-in providers.** Both are derived from one secret. Mandates under a bridged root stop verifying after a rotation unless counterparties pick up the new root key; the rotation procedure is written down but has not been rehearsed on the live issuer.
10. **The demo agents show as "Unverified agent".** Their keys are in this public repository, so they must never be verified on a production issuer. A real agent publishes its own key on its own domain.

## Not fixed: product gaps

- **No notification when a confirmation is waiting.** The dashboard shows pending confirms and refreshes every 15 seconds while open; nothing reaches the principal otherwise. Needs email or push, which needs a provider.
- **Dashboard limits.** The ledger view stops at 200 records, and there is no search or paging beyond the outcome filter. No list of open sessions, only "sign out" and "sign out everywhere".
- **The spec lives in two places.** `SPEC.md` is at v0.2 and matches the code. The Claude Docs copy has not been updated. The confirm page is not described in the spec.
- **Nothing is published.** The packages are not on npm or PyPI, their version numbers still say 0.1.0, and `@getwarrant/node` has no README of its own.
- **MCP is stdio only in the example.** `guardTool` works with any transport, but a remote (HTTP) MCP server example is not written.
- **Old mandates are void.** Protocol 0.2 does not accept 0.1 mandates. Only test mandates existed.

## Not fixed: operations

- **Deploys still come from a laptop** until item 6 above is done. Database migrations are applied by hand in any case.
- **The live checks are not in CI.** `scripts/e2e.ts`, `scripts/consent-browser.ts`, `demo/race.ts`, `demo/mcp.ts` and `demo/live.ts` sign in through the demo wallet and write test data, so they need the development project from item 2.
- **Nobody is paged.** The uptime workflow fails and GitHub emails the repository owner. It runs at most every half hour and GitHub may delay scheduled runs.
- **Test data in the production database** (item 3).
- **`supabase config push` offers to change more than it should.** It also proposes resetting the project's sign-in settings to local defaults. Answer yes to the api section only.

## Not started: go to market

- **Writing your own mandate is new (29 Dec) and has gaps.**
  - Signed with a real Touch ID passkey on `getwarrant.dev` on 29 Dec (Google sign-in): form, full terms, approval, the "give the agent this code" screen, collection by the named agent (another agent got 404), revoke from the dashboard, then collection refused as `revoked`. No action was attempted under that mandate, and the Copy button was not pressed.
  - The person types action and service names as the agent spells them (`travel:book_flight`, `iata:*`). There is no list to pick from and nothing checks that the agent or any service understands a name.
  - The agent is not told. The person has to pass on the mandate id, and the agent's software has to call `collectMandate`. Nothing notifies the agent, and the Python package has no agent side at all.
  - `confirm_on` and `may_not` cannot be set in the form.
- **Who pays is decided (22 Dec): counterparties, by verified action.** The libraries and spec stay free. Metering is live; what is missing before a first invoice:
  - The price is published (29 Dec, Ashan's decision): US$0.01 per verified action after 1,000 a month, US$0.005 past 100,000 in a month, custom above a million. It is written into the landing page and the usage page, not into the issuer: the usage answer carries no price, so the libraries cannot report a cost. The landing page says "talk to us" for large volumes and gives no way to do so. Denied actions count as verified actions and would be charged.
  - Billing. Nothing sends an invoice or takes a card; this needs a Stripe account (Ashan's) and terms of service.
  - Enforcement. Going over the allowance changes nothing; the issuer only reports it.
  - A way to reach a counterparty: registration takes a key and a name, no email or contact.
  - A sign-in for counterparties. The usage page (`/usage`) is opened with a five-minute link made by the service's own code (`verifier.usageLink()`); there is no account, no team access and no way to open it without running code. Anyone who gets the link within five minutes can read the numbers.
  - The usage page shows counts and what they would cost at the published price: no invoice, no list of the individual actions behind a count.
  - The count is only what reaches the issuer. A counterparty that verifies locally and posts no ledger record is not counted (it also gets no shared spending total, replay refusal or confirmations). The count is written after the record, not in the same transaction, so a database error at that moment loses one count; it is logged.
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

## Done on 15 December 2026

- Protocol 0.2: the version number now matches the wire format. Conformance vectors moved to `vectors/v0.2.json` (13 cases).
- Sign-in through a real provider: the issuer can bridge any OpenID Connect provider (start, one-time nonce, id-token check, return page at `/auth`). Not switched on; see "Waiting on Ashan".
- Sessions: signing in gives a one-hour session that can be ended, in this browser or everywhere. The pages use it.
- Mandates no longer die after an hour: the identity assertion inside a mandate is now written to last as long as the mandate. Before this, a seven-day mandate stopped verifying when the one-hour sign-in assertion expired.
- An assertion with no expiry or an unknown assurance level is refused (core and Python).
- Domain proofs are re-read daily; a withdrawn key stops being accepted, an unreachable domain gets a week.
- Counterparty names with no domain can be approved by the operator.
- Revocation push: counterparties register an address and the issuer posts a signed notice on revoke. Node and Python verifiers accept it.
- Lost passkey: a confirmation can be answered with any passkey the principal holds, including one made after signing in on a new device.
- Rate limits on every open endpoint, refusing when the counter is unavailable.
- Issuer key rotation: retired keys stay published, statuses may be signed by the newer key, verifiers follow the discovery document.
- A refused replay is written to the ledger, signed by the issuer, once per action per minute. The dashboard shows it, and its "Agent" column, which was always blank, is fixed.
- Python verifies locally: `LocalWarrantVerifier` runs the seven checks itself and passes all conformance vectors. Its action hash now keeps JSON nulls like the other implementations.
- The issuer answers `503` when it cannot reach its database, where it used to answer as if the database were empty. `GET /health` added.
- The `warrant` schema is exposed through the project's API settings, which survive Postgres upgrades.
- Uptime check every half hour (`.github/workflows/uptime.yml`); deploy-from-commit workflow written, waiting on a secret.
- Checked on the live issuer after all of the above: `scripts/e2e.ts`, the scripted trip, the spending race, the MCP example, the browser consent test, and the full walk-through (consent, confirm, sub-agent revoke, revoke) against the new pages served from localhost. Unit tests: core 44, Node 12, Python 100, provider sign-in check offline.
- 15 Dec: Google connected as sign-in provider `google` (bridged root, level `low`). OAuth client `Warrant web` in Google Cloud project `Warrant`; redirect addresses `https://getwarrant.dev/auth` and `http://localhost:8788/auth`; no client secret is used.
- 20 Dec: the dashboard's summary line says when a mandate was revoked (it used to read "expired" with the expiry date).
- 22 Dec: usage metering per counterparty (verified actions by month, split by outcome and by hosted or local), `POST /counterparties/usage`, `usage()` in the Node and Python verifiers, per-counterparty plans, and a pricing section on the landing page. Checked on the live issuer: the end-to-end script counted its own actions and refused an impostor's and an unsigned read; the scripted trip showed hosted checks counted.
- 29 Dec: a usage page for counterparties at `/usage`, opened by a signed five-minute link from `usageLink()` (Node) or `usage_link()` (Python); the issuer's discovery document says where the page is (`endpoints.usage_page`). Checked in a browser against the live issuer with links from both libraries: the demo hotel's counts shown, an old link and a malformed one refused with a plain message, the link removed from the address bar. Checked on a local copy of the page, not on getwarrant.dev.
- 29 Dec: a person can write a mandate themselves. New mandate on `/account` files a request (`POST /requests/own`) that only its author can approve on the consent page; the agent collects the result by mandate id (`GET /mandates/:id/token`, `agent.collectMandate(id)` in Node). Checked on the live issuer by the end-to-end script: unregistered agent, missing sign-in, half a spend limit and another person's approval all refused; only the named agent could collect, and not after revocation. The form was checked in a browser on a local copy up to the consent page.
- 29 Dec: plainer words on the pages people read (Ashan's decision). "Principal" became "you", "counterparty" became "service", "issuer" became "Warrant", "sub-agent" became "another agent", "ledger" became "activity", "dry run" became "test check", and the signature algorithms and "assurance" level left the consent page. The spec, the libraries, the API and the READMEs keep the technical terms. Seen in a browser on a local copy: the usage page, the mandates page with no mandates, and the top of the consent page. Not seen with the new words: the full terms, the "Mandate issued" screen, a mandate's details and activity, and the confirm screen, because those need a passkey bound to `getwarrant.dev`. No glossary yet maps the plain words to the technical ones for developers.
