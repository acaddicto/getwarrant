# Demo: Tripwise books a trip under a mandate

Two counterparties, two agents, one principal, the live issuer.

| Part | Runs as | Verifies how |
| --- | --- | --- |
| `airline.ts` | Express on :4010, `iata:SQ` | Locally, with `@getwarrant/node`: its own key, its own trusted roots |
| `hotel.py` | FastAPI on :4020, `api:booking.com` | Through the issuer's hosted verifier, with `warrant-fastapi` |
| `agent.ts` | Tripwise and FareScout | `AgentClient`: request, delegate, sign actions |
| scripted principal (in `agent.ts`) | the human, automated | approves the consent with a lower per-booking cap, answers the confirm, revokes |

```
cd demo && npm install && pip install -e ../packages/python && npm run demo
```

What you will see, in order: the mandate request and consent URL; the principal approving with a $550 cap instead of the $600 asked; delegation to FareScout; FareScout's $478 flight booked at hop 2; FareScout refused a hotel (out of scope for its sub-mandate); Tripwise's $540 hotel hold answered 202 and held for the principal; the principal confirming; the identical request repeated with `Warrant-Confirm` and accepted; a replay of the tokens with a forged signature refused; the principal revoking; the next booking attempt refused once the airline's 30-second status cache expires.

## Hands-on: you are the principal

```
cd demo && npm install && python3 -m venv .venv && .venv/bin/pip install fastapi uvicorn ../packages/python && npm run live
```

`live.ts` starts the airline and the hotel, then opens the consent page at `https://getwarrant.dev` (set `LIVE_SITE=http://localhost:8788` to serve this checkout's copy of the site instead). You sign in with the demo wallet, create a passkey, change the limits if you like and approve; the agents then act under what you signed, pausing before each step. The $540 hotel hold trips the confirm threshold and opens `/confirm/<ref>`, which you answer with the same passkey. At the end you open the dashboard at `/account`, read the ledger and revoke. Lower the per-booking cap below $478 on the consent page to watch the flight get refused. Build `packages/core` and `packages/node` first (`npm ci && npm run build` in each).

Set `PER_TXN_CAP=40000` to watch the flight itself get refused at the airline (`over_limit`), which is the point of the whole thing.

The demo talks to the production issuer and leaves its mandates there, revoked. The `demo-wallet` root it signs in with is a development root; it will not exist on a real deployment.

## An MCP server behind a mandate

```bash
npm run mcp
```

`mcp-server.ts` is a small MCP server that sells office supplies. Its `place_order` and `cancel_order` tools are wrapped with `guardTool` from `@getwarrant/node`, so they only run when the calling agent passes a mandate and a signature over the exact arguments in `_warrant`. `mcp.ts` signs a mandate with a scripted principal ($100 an order, $200 in total, orders only), connects over stdio and calls the tools six ways: with no mandate, within it, the same signed call twice, over the limit, outside the scope, and after revocation. One order runs; the rest are refused with the reason.

To put this in front of your own server: build a `Verifier` with your counterparty name and signing key, wrap each handler with `guardTool`, add `_warrant` to the tool's input schema, and return `toolErrorResult` for refusals. Give each call something unique in its arguments (an order key), because a mandate records each signed action once.

## Other checks

`npm run race` fires eight simultaneous spends at a $1,000 mandate and checks the total holds, that a repeated signed action is refused, and that a call not signed by the counterparty is refused.
