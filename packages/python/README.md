# warrant-fastapi

Require a verified agent mandate on a FastAPI route. Two verifiers, same headers, same `require(...)` dependency:

- `WarrantVerifier` asks the Warrant issuer's hosted verifier (`POST /verify`), which also writes the ledger record. Nothing is checked in your process: it parses the two headers, hashes the request body the same way the agent did (RFC 8785 JCS + SHA-256), and maps the verdict to HTTP.
- `LocalWarrantVerifier` runs the seven checks in your process, against identity roots you choose to trust. See [Local verification](#local-verification).

```python
from fastapi import Depends, FastAPI
from warrant_fastapi import WarrantVerifier, WarrantResult

app = FastAPI()
# key_seed: this service's 32-byte Ed25519 private seed, from your secret store. It signs every call to the issuer,
# so nobody else can record actions in your name. Needs: pip install "warrant-fastapi[signing]"
warrant = WarrantVerifier("https://vvnvwrefyrrapjhmpajr.supabase.co/functions/v1/warrant", counterparty="api:booking.com",
                          key_id="api:booking.com#k1", key_seed=SEED)

@app.post("/hold")
async def hold(body: dict, w: WarrantResult = Depends(warrant.require("travel:book_hotel"))):
    return {"held": True, "ledger": w.ledger["ref"], "hop": w.hop}
```

| Verdict | Response |
| --- | --- |
| allow | route runs; `WarrantResult` carries the checks and the ledger ref |
| confirm | `202 {"error":"confirm","confirm_ref":…,"poll":…}` (or, with `on_confirm="wait"`, polls up to two minutes) |
| deny | `403 {"error":"<reason>","message":…,"checks":[…]}` |
| missing headers | `401` |

Agents hash exactly the JSON body they send. If your route hashes something else, pass `describe=lambda req, body: {...}` and publish that convention to agents.

## Local verification

`WarrantVerifier` trusts the issuer's decision. `LocalWarrantVerifier` does what `@getwarrant/node` does: it fetches the issuer's published keys, the agents' keys and the signed status, then decides for itself. The seven checks are signatures and chain, principal binding, status, attenuation, scope, limits and the confirm threshold. It signs the ledger record with your key and posts it to the issuer.

```python
from warrant_fastapi import LocalWarrantVerifier, WarrantResult

warrant = LocalWarrantVerifier(
    "https://vvnvwrefyrrapjhmpajr.supabase.co/functions/v1/warrant",
    counterparty="api:booking.com",
    key_id="api:booking.com#k1", key_seed=SEED,        # required: every ledger record is signed with it
    trusted_roots={"eudi-wallet": EUDI_PUBLIC_KEY},    # root id -> raw 32-byte Ed25519 public key
    min_level=lambda action: "high" if action.get("amount", 0) > 100_000 else "substantial",  # optional
)

@app.post("/hold")
async def hold(body: dict, w: WarrantResult = Depends(warrant.require("travel:book_hotel"))):
    return {"held": True, "ledger": w.ledger["ref"], "limits": w.verdict["effective"]["limits"]}
```

Needs `pip install "warrant-fastapi[signing]"` (the `cryptography` package, for Ed25519 and P-256).

| | `WarrantVerifier` (hosted) | `LocalWarrantVerifier` |
| --- | --- | --- |
| Who decides | the issuer | your process |
| Which identity roots count | whatever the issuer accepts | only those in `trusted_roots` |
| Round trips per request | one (`POST /verify`) | one (`POST /l/{root}`), plus keys and status when their caches run out |
| Your key | optional against a development issuer | required |
| Dependencies | none beyond FastAPI and httpx | `cryptography` |

Use the hosted verifier to get going, or when you are content to take the issuer's word. Use the local one when the decision has to be yours: you choose the roots and the assurance level an action needs, a mandate the issuer would wave through still has to pass your checks, and the ledger holds a record you signed.

The issuer still has the last word on an allow, because only it sees every counterparty's spend: if it refuses the record (`over_limit`, `revoked`, `replayed`), the request is denied with that reason and an extra failed check named "Issuer record". If the issuer cannot be reached the route answers `502 issuer_unreachable`; nothing is allowed on a stale status. Discovery and agent keys are cached for five minutes, the status until five seconds before its `ttl`.

Without FastAPI, call it directly:

```python
from warrant_fastapi.local import decode_mandate, verify_action, VerifyContext

check = await warrant.check([decode_mandate(t) for t in tokens], action, confirm_ref)   # fetches, verifies, records
check.verdict["decision"], check.verdict["checks"], check.ledger

verdict = verify_action(chain, action, status, VerifyContext(now=now, keys=keys, trusted_roots=roots))   # pure, offline
```

`verify_action` is a port of `@getwarrant/core` and is run against the shared vectors in `vectors/v0.2.json`. `warrant_fastapi.local` also has the ledger helpers (`build_record`, `record_body`, `record_hash`, `sign_record_as_verifier`), which produce the same bytes as the TypeScript ones.

One thing to know when building JSON by hand: canonical JSON keeps `null` and drops what JavaScript calls `undefined`. In the dicts this module takes, a missing key is `undefined` and `None` is `null`, so leave out what is absent instead of setting it to `None`.

```
pip install -e ".[test]" && pytest
```

### Reading your usage

`await verifier.usage()` returns what the issuer has counted for your service by month: verified actions (one per decision it recorded for you), split by outcome, and the monthly allowance. Nothing is billed while Warrant is in preview.

`await verifier.usage_link()` returns a link that shows the same numbers in a browser. It is good for five minutes and read-only; treat it like a short-lived password.

### Hearing about revocations at once

A local verifier caches the mandate's status for the issuer's `ttl` (30 seconds by default), so a revoked mandate can be honoured for that long. To close the gap, give the issuer a public https address on your own domain and route it to the verifier:

```python
@app.on_event("startup")
async def _hook():
    await warrant.set_revocation_hook("https://api.booking.com/warrant/revocations")

@app.post("/warrant/revocations", status_code=204)
async def revocations(body: dict):
    if not await warrant.accept_revocation(body):   # checks the issuer's signature; drops the cached status
        raise HTTPException(400)
```
