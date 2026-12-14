"""LocalWarrantVerifier against a fake issuer (httpx.MockTransport): nothing here touches the network."""
import copy

import httpx
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from warrant_fastapi import LocalWarrantVerifier, WarrantResult, WarrantVerifier, action_hash, jcs
from warrant_fastapi.local import IssuerError, b64url, record_body, record_hash, verify_json, verify_record_signature

import wfixture as fx
from wfixture import FakeIssuer, keys

TRIPWISE = fx.build_tripwise()
FARESCOUT = fx.build_farescout(TRIPWISE)
CHAIN = [TRIPWISE, FARESCOUT]
AIRLINE = keys.airline


class Clock:
    def __init__(self, t: float = fx.NOW):
        self.t = t

    def __call__(self) -> float:
        return self.t


def make(issuer: FakeIssuer, clock: Clock = None, counterparty: str = "iata:SQ", **kw) -> LocalWarrantVerifier:
    return LocalWarrantVerifier(issuer.base, counterparty, key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots=fx.TRUSTED_ROOTS,
                                client=issuer.client(), now=clock or Clock(), **kw)


def failed(verdict):
    return [(c["step"], c["name"], c["reason"]) for c in verdict["checks"] if not c["ok"]]


def test_key_is_required():
    with pytest.raises((TypeError, ValueError)):
        LocalWarrantVerifier("https://warrant.example", "iata:SQ", trusted_roots={})
    with pytest.raises(ValueError):
        LocalWarrantVerifier("https://warrant.example", "iata:SQ", key_id="k", key_seed=None, trusted_roots={})


async def test_allow_posts_a_record_signed_by_this_verifier():
    issuer = FakeIssuer()
    v = make(issuer)
    act = fx.action()
    c = await v.check(CHAIN, act)
    assert c.verdict["decision"] == "allow" and len(c.verdict["checks"]) == 7 and c.chain == CHAIN

    # Registered once, with the public half of the key the record is signed with.
    assert issuer.counterparties == {AIRLINE.kid: {"id": "iata:SQ", "public_key": AIRLINE.public_key}}
    assert len(issuer.records) == 1
    rec = issuer.records[0]
    kid, _, sig = rec["sig"]["verifier"].rpartition(":")
    assert kid == AIRLINE.kid
    assert verify_json(sig, record_body(rec), AIRLINE.public_key)
    assert verify_record_signature(rec["sig"]["verifier"], rec, {AIRLINE.kid: AIRLINE.public_key})
    assert not verify_json(sig, {**record_body(rec), "decision": "deny"}, AIRLINE.public_key)
    assert {k: rec[k] for k in rec if k not in ("ref", "at", "sig")} == {
        "prev": None, "mandate": {"id": fx.FARESCOUT_ID, "root": fx.TRIPWISE_ID}, "hop": 2, "agent": "did:web:farescout.ai",
        "counterparty": "iata:SQ", "action": {"type": "travel:book_flight", "amount": 47800, "ccy": "USD", "hash": fx.ACTION_HASH},
        "decision": "allow", "reason": None, "status_asof": fx.NOW}
    assert rec["sig"]["agent"] == act["sig"] and rec["ref"].startswith("led_")
    assert c.ledger == {"ref": rec["ref"], "seq": 1, "hash": record_hash(rec)}


async def test_second_action_chains_to_the_first_and_caches_are_used():
    issuer = FakeIssuer()
    v = make(issuer)
    first = await v.check(CHAIN, fx.action(amount=1000))
    second = await v.check(CHAIN, fx.action(amount=1000, hash="11" * 32))
    third = await v.check(CHAIN, fx.action(type="travel:search", amount=None, ccy=None, hash="22" * 32))   # out of scope for the sub-agent
    assert [c.verdict["decision"] for c in (first, second, third)] == ["allow", "allow", "deny"]
    assert [r["prev"] for r in issuer.records] == [None, first.ledger["hash"], second.ledger["hash"]]
    assert issuer.records[2]["reason"] == "out_of_scope" and "amount" not in issuer.records[2]["action"]
    assert issuer.count("POST", "/l/") == 3                         # no prev_mismatch round trips
    assert issuer.count("GET", "/.well-known/warrant.json") == 1    # discovery cached
    assert issuer.count("GET", "/agents/") == 2                     # one per DID, cached
    assert issuer.count("POST", "/counterparties") == 1             # registered once
    assert issuer.count("GET", "/r/") == 3                          # each recorded spend drops the cached status


async def test_status_is_cached_until_five_seconds_before_ttl_and_can_be_forgotten():
    issuer, clock = FakeIssuer(), Clock()
    v = make(issuer, clock)
    search = lambda h: fx.action(by=keys.tripwise, type="travel:search", amount=None, ccy=None, hash=h * 32)
    await v.check([TRIPWISE], search("01"))
    await v.check([TRIPWISE], search("02"))
    assert issuer.count("GET", "/r/") == 1                          # no spend, so the status stays cached
    clock.t += 24
    await v.check([TRIPWISE], search("03"))
    assert issuer.count("GET", "/r/") == 1
    clock.t += 1                                                    # ttl 30 - 5
    issuer.now = int(clock.t)
    await v.check([TRIPWISE], search("04"))
    assert issuer.count("GET", "/r/") == 2
    v.forget_status(fx.TRIPWISE_ID)
    await v.check([TRIPWISE], search("05"))
    assert issuer.count("GET", "/r/") == 3
    # Agent keys and discovery last five minutes.
    assert issuer.count("GET", "/agents/") == 1 and issuer.count("GET", "/.well-known/warrant.json") == 1
    clock.t += 300
    issuer.now = int(clock.t)
    await v.check([TRIPWISE], search("06"))
    assert issuer.count("GET", "/agents/") == 2 and issuer.count("GET", "/.well-known/warrant.json") == 2


@pytest.mark.parametrize("error,step", [("replayed", 1), ("over_limit", 6), ("revoked", 3)])
async def test_issuer_refusing_the_record_turns_an_allow_into_a_deny(error, step):
    issuer = FakeIssuer()
    issuer.refuse = error
    v = make(issuer)
    c = await v.check(CHAIN, fx.action())
    assert c.verdict["decision"] == "deny" and c.verdict["reason"] == error and c.ledger is None
    assert failed(c.verdict) == [(step, "Issuer record", error)]
    assert len(c.verdict["checks"]) == 8 and all(k["ok"] for k in c.verdict["checks"][:7])
    assert issuer.records == [] and issuer.count("POST", "/l/") == 1
    # The cached status was dropped, so the next check sees what the issuer now says.
    await v.check(CHAIN, fx.action(hash="33" * 32))
    assert issuer.count("GET", "/r/") == 2 and len(issuer.records) == 1


async def test_prev_mismatch_is_retried_with_the_head_the_issuer_names():
    issuer = FakeIssuer()
    other = make(issuer)                                            # another process of this counterparty writes first
    first = await other.check(CHAIN, fx.action(amount=1000))
    v = make(issuer)                                                # knows nothing of the tree's ledger yet
    c = await v.check(CHAIN, fx.action(amount=1000, hash="44" * 32))
    assert c.verdict["decision"] == "allow"
    assert issuer.count("POST", "/l/") == 3                         # first, rejected attempt, retry
    assert [r["prev"] for r in issuer.records] == [None, first.ledger["hash"]]
    rec = issuer.records[1]
    assert verify_record_signature(rec["sig"]["verifier"], rec, {AIRLINE.kid: AIRLINE.public_key})   # re-signed over the new prev
    assert c.ledger["hash"] == record_hash(rec) and c.ledger["seq"] == 2
    # …and from then on it knows the head.
    await v.check(CHAIN, fx.action(amount=1000, hash="55" * 32))
    assert issuer.count("POST", "/l/") == 4


async def test_prev_mismatch_back_to_null_and_giving_up_after_three_retries():
    issuer = FakeIssuer()
    v = make(issuer)
    await v.check(CHAIN, fx.action(amount=1000))
    issuer.head, issuer.records = None, []                          # the issuer's tree was reset
    c = await v.check(CHAIN, fx.action(amount=1000, hash="66" * 32))
    assert c.verdict["decision"] == "allow" and issuer.records[0]["prev"] is None

    def never(request: httpx.Request) -> httpx.Response:
        if request.method == "POST" and request.url.path.startswith("/l/"):
            never.posts += 1
            return httpx.Response(409, json={"error": "prev_mismatch", "message": f"expected prev {'ab' * 32}"})
        return issuer.handle(request)
    never.posts = 0
    stuck = LocalWarrantVerifier(issuer.base, "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots=fx.TRUSTED_ROOTS,
                                 client=httpx.AsyncClient(transport=httpx.MockTransport(never)), now=Clock())
    with pytest.raises(IssuerError, match="409 prev_mismatch"):
        await stuck.check(CHAIN, fx.action(amount=1000, hash="77" * 32))
    assert never.posts == 4                                         # the first attempt and three retries


async def test_confirm_then_confirmed_retry_redeems_and_posts_no_record():
    issuer = FakeIssuer()
    v = make(issuer)
    act = fx.action(amount=54000)
    held = await v.check(CHAIN, act)
    assert held.verdict["decision"] == "confirm" and len(issuer.records) == 1
    ref = held.ledger["confirm_ref"]
    assert ref == issuer.records[0]["confirm"]["ref"] and held.ledger["poll"].endswith(ref)

    # Retrying before the principal answers is still a confirm (and records again, as the Node verifier does).
    early = await v.check(CHAIN, act, ref)
    assert early.verdict["decision"] == "confirm" and issuer.redeems == []

    # The principal allows it: the issuer counts the amount and reports the confirm as allowed for this hash.
    issuer.confirms[ref]["decision"] = "allow"
    issuer.status["spent"] = 54000
    posts_before, status_before = issuer.count("POST", "/l/"), issuer.count("GET", "/r/")
    c = await v.check(CHAIN, act, ref)
    assert c.verdict["decision"] == "allow"
    assert c.verdict["checks"][6]["detail"] == "already confirmed by the principal for this exact action"
    assert c.verdict["checks"][5]["detail"] == "54000 ≤ per_txn 60000 · 54000 ≤ total 60000"
    assert c.ledger == {"ref": ref, "seq": -1, "hash": "", "confirm_ref": ref}
    assert issuer.count("POST", "/l/") == posts_before              # no ledger record for a redeemed confirmation
    assert issuer.count("GET", "/r/") == status_before + 1          # a fresh status, not the cached one
    assert len(issuer.redeems) == 1 and issuer.redeems[0]["kid"] == AIRLINE.kid
    assert verify_json(issuer.redeems[0]["sig"], {"redeem": ref}, AIRLINE.public_key)
    assert issuer.redeems[0]["sig"] == fx.sign_json({"redeem": ref}, AIRLINE.secret_key)

    # A confirmation is good once.
    again = await v.check(CHAIN, act, ref)
    assert again.verdict["decision"] == "deny" and again.verdict["reason"] == "replayed" and again.ledger is None
    assert failed(again.verdict) == [(1, "Issuer record", "replayed")]
    assert issuer.count("POST", "/l/") == posts_before and len(issuer.redeems) == 1


async def test_a_confirmation_for_another_action_does_not_carry_over():
    issuer = FakeIssuer()
    v = make(issuer)
    held = await v.check(CHAIN, fx.action(amount=54000))
    ref = held.ledger["confirm_ref"]
    issuer.confirms[ref]["decision"] = "allow"
    other = await v.check(CHAIN, fx.action(amount=55000, hash="88" * 32), ref)
    assert other.verdict["decision"] == "confirm" and issuer.redeems == []
    unknown = await v.check(CHAIN, fx.action(amount=54000), "cfm_does_not_exist")
    assert unknown.verdict["decision"] == "confirm" and issuer.redeems == []


async def test_bad_signatures_and_malformed_chains_are_not_recorded():
    issuer = FakeIssuer()
    v = make(issuer)
    c = await v.check(CHAIN, fx.action(by=keys.rogue))
    assert (c.verdict["decision"], c.verdict["reason"], c.ledger) == ("deny", "bad_signature", None)
    assert issuer.count("POST", "") == 0
    calls = len(issuer.calls)
    for chain in ([], [{**TRIPWISE, "ver": "0.1"}], [TRIPWISE, "nonsense"]):
        c = await v.check(chain, fx.action())
        assert (c.verdict["decision"], c.verdict["reason"], c.ledger) == ("deny", "malformed", None)
    assert len(issuer.calls) == calls                               # denied before anything is fetched
    no_limits = fx.build_unsigned({k: val for k, val in fx.draft().items() if k != "limits"})
    no_limits = fx.co_sign(no_limits, {"alg": "EdDSA", "value": fx.sign_json(fx.signing_payload(no_limits, 0), keys.principal.secret_key)})
    c = await v.check([no_limits], fx.action(by=keys.tripwise))     # the reference throws here; this verifier fails closed
    assert (c.verdict["decision"], c.verdict["reason"], c.ledger) == ("deny", "malformed", None)
    assert failed(c.verdict)[0][:2] == (1, "Signature chain")
    assert issuer.count("POST", "") == 0


async def test_denials_past_check_1_are_recorded():
    issuer = FakeIssuer()
    issuer.status = {"status": "revoked", "spent": 0, "reason": "principal"}
    v = make(issuer)
    c = await v.check(CHAIN, fx.action())
    assert c.verdict["reason"] == "revoked" and issuer.records[0]["decision"] == "deny" and issuer.records[0]["reason"] == "revoked"
    assert c.ledger["seq"] == 1


async def test_only_trusted_roots_and_the_issuers_own_assertions_are_accepted():
    issuer = FakeIssuer()
    v = LocalWarrantVerifier(issuer.base, "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots={"aadhaar": keys.root.public_key},
                             client=issuer.client(), now=Clock())
    c = await v.check(CHAIN, fx.action())
    assert c.verdict["reason"] == "principal_unverified" and failed(c.verdict)[0][0] == 2
    strict = make(FakeIssuer(), min_level=lambda a: "high")
    assert (await strict.check(CHAIN, fx.action())).verdict["decision"] == "allow"        # the fixture assertion is "high"


async def test_an_agent_the_issuer_does_not_know_cannot_act():
    issuer = FakeIssuer()
    del issuer.agents["did:web:farescout.ai"]
    c = await make(issuer).check(CHAIN, fx.action())
    assert c.verdict["reason"] == "bad_signature" and issuer.records == []


async def test_every_discovery_key_is_an_issuer_key_and_rotation_refetches_once():
    issuer, clock = FakeIssuer(), Clock()
    issuer.issuer_keys = [keys.issuer, keys.issuer_next]
    issuer.status_key = keys.issuer_next                            # status signed by the second published key
    assert (await make(issuer, clock).check(CHAIN, fx.action())).verdict["decision"] == "allow"

    # Now a verifier that cached discovery before the issuer published its new key.
    issuer = FakeIssuer()
    v = make(issuer, clock)
    assert (await v.check(CHAIN, fx.action(amount=100))).verdict["decision"] == "allow"
    issuer.issuer_keys = [keys.issuer, keys.issuer_next]
    issuer.status_key = keys.issuer_next
    clock.t += 10
    issuer.now = int(clock.t)
    c = await v.check(CHAIN, fx.action(amount=100, hash="99" * 32))
    assert c.verdict["decision"] == "allow"
    assert issuer.count("GET", "/.well-known/warrant.json") == 2    # refetched because the status named an unknown key

    # A key the issuer never published stays unknown: one more look, then a deny.
    issuer.status_key = keys.rogue
    clock.t += 10
    issuer.now = int(clock.t)
    c = await v.check(CHAIN, fx.action(amount=100, hash="aa" * 32))
    assert c.verdict["reason"] == "stale"
    assert issuer.count("GET", "/.well-known/warrant.json") == 3
    # The same for a mandate that names a made-up issuer key, and no refetch storm when such requests repeat.
    issuer.status_key = keys.issuer_next
    forged = copy.deepcopy(TRIPWISE)
    forged["sig"][1]["kid"] = fx.ISSUER_ID + "#k9"
    clock.t += 10
    issuer.now = int(clock.t)
    c = await v.check([forged], fx.action(by=keys.tripwise))
    assert c.verdict["reason"] == "bad_signature"
    assert issuer.count("GET", "/.well-known/warrant.json") == 4
    for _ in range(3):
        await v.check([forged], fx.action(by=keys.tripwise))        # immediately again: inside the refetch floor
    assert issuer.count("GET", "/.well-known/warrant.json") == 4


async def test_issuer_id_comes_from_discovery():
    issuer = FakeIssuer()
    other_aud = fx.issue_root_assertion({"root": fx.ROOT_ID, "sub": "pw_7f31c2a9", "aud": "did:web:elsewhere.example", "level": "high",
                                         "iat": fx.T0, "exp": fx.T0 + 86400}, keys.root)
    d = fx.draft()
    d["principal"]["assertion"] = other_aud
    c = await make(issuer).check([fx.issue_mandate(d)], fx.action(by=keys.tripwise))
    assert c.verdict["reason"] == "principal_unverified"
    assert c.verdict["checks"][-1]["detail"] == "assertion scoped to did:web:elsewhere.example, not did:web:warrant.example"


async def test_passkey_mandates_must_have_been_signed_on_a_page_the_issuer_publishes():
    act = fx.action(by=keys.tripwise)
    published = {"rp_id": fx.RP, "origin": fx.ORIGIN, "origins": [fx.ORIGIN, "https://consent.issuer.example"]}

    async def decision(mandate, webauthn):
        issuer = FakeIssuer()
        issuer.webauthn = webauthn
        return (await make(issuer).check([mandate], act)).verdict

    assert (await decision(fx.passkey_mandate(), published))["decision"] == "allow"
    assert (await decision(fx.passkey_mandate(origin="https://consent.issuer.example", rp="consent.issuer.example"), published))["decision"] == "allow"
    # Listed origin, but the authenticator was scoped to another relying party.
    assert (await decision(fx.passkey_mandate(rp="evil.example"), published))["reason"] == "bad_signature"
    # Signed on a page the issuer does not publish: held to the issuer's own origin, which it cannot meet.
    assert (await decision(fx.passkey_mandate(origin="https://evil.example", rp="evil.example"), published))["reason"] == "bad_signature"
    assert (await decision(fx.passkey_mandate(origin="https://evil.example"), {"rp_id": fx.RP, "origin": fx.ORIGIN}))["reason"] == "bad_signature"
    assert (await decision(fx.passkey_mandate(), {"rp_id": fx.RP, "origin": fx.ORIGIN}))["decision"] == "allow"    # origins defaults to [origin]
    # localhost only when the issuer says it is in development.
    local = fx.passkey_mandate(origin="http://localhost:8787", rp="localhost")
    assert (await decision(local, published))["reason"] == "bad_signature"
    assert (await decision(local, {**published, "dev_localhost": True}))["decision"] == "allow"
    assert (await decision(fx.passkey_mandate(origin="http://127.0.0.1:8787", rp="127.0.0.1"), {**published, "dev_localhost": True}))["decision"] == "allow"
    # No webauthn block published: no expectations beyond the challenge binding (as the Node verifier).
    assert (await decision(fx.passkey_mandate(origin="https://evil.example", rp="evil.example"), None))["decision"] == "allow"


async def test_issuer_outage_raises():
    def down(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "unavailable"})
    v = LocalWarrantVerifier("https://warrant.example", "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots=fx.TRUSTED_ROOTS,
                             client=httpx.AsyncClient(transport=httpx.MockTransport(down)))
    with pytest.raises(IssuerError):
        await v.check(CHAIN, fx.action())


# ---- through FastAPI ---------------------------------------------------------------------------------------------

BODY = {"flight": "SQ529", "amount": 47800, "ccy": "USD"}


def headers(body: dict, by=keys.farescout, counterparty: str = "iata:SQ", chain=CHAIN, **extra) -> dict:
    s = fx.sign_action(action_hash(body), by, counterparty)
    return {"Warrant-Mandate": fx.tokens(*chain), "Warrant-Action-Signature": f"{s['kid']}:{s['sig']}", **extra}


def app_with(verifier, **require_kw) -> TestClient:
    app = FastAPI()

    @app.post("/book")
    async def book(body: dict, w: WarrantResult = Depends(verifier.require("travel:book_flight", **require_kw))):
        return {"booked": True, "decision": w.decision, "hop": w.hop, "ledger": w.ledger, "effective": (w.verdict or {}).get("effective")}

    return TestClient(app)


def test_require_allows_holds_and_denies_like_the_hosted_verifier():
    issuer = FakeIssuer()
    client = app_with(make(issuer, Clock()))

    r = client.post("/book", json=BODY, headers=headers(BODY))
    assert r.status_code == 200, r.text
    j = r.json()
    assert j["decision"] == "allow" and j["hop"] == 2 and j["ledger"]["seq"] == 1 and j["effective"]["limits"]["total"] == 60000
    assert issuer.records[0]["action"] == {"type": "travel:book_flight", "amount": 47800, "ccy": "USD", "hash": action_hash(BODY)}

    assert client.post("/book", json=BODY).status_code == 401
    assert client.post("/book", json=BODY, headers={"Warrant-Mandate": fx.tokens(*CHAIN)}).json()["detail"]["error"] == "signature_required"
    r = client.post("/book", json=BODY, headers={**headers(BODY), "Warrant-Mandate": "wrt.bm9wZQ"})
    assert r.status_code == 400 and r.json()["detail"]["error"] == "malformed"

    # A body other than the one the agent signed.
    r = client.post("/book", json={**BODY, "amount": 100}, headers=headers(BODY))
    assert r.status_code == 403 and r.json()["detail"]["error"] == "bad_signature" and r.json()["detail"]["checks"][0]["ok"] is False

    big = {**BODY, "amount": 60001}
    r = client.post("/book", json=big, headers=headers(big))
    assert r.status_code == 403 and r.json()["detail"]["error"] == "over_limit" and r.json()["detail"]["message"] == "60001 > per_txn 60000"

    # The 47800 above is spent; 54000 more would pass the sub-mandate's 60000 total.
    held = {**BODY, "amount": 54000}
    r = client.post("/book", json=held, headers=headers(held))
    assert r.status_code == 403 and r.json()["detail"]["message"] == "spent 47800 + 54000 > total 60000"

    issuer = FakeIssuer()
    client = app_with(make(issuer, Clock()))
    r = client.post("/book", json=held, headers=headers(held))
    assert r.status_code == 202 and r.json()["detail"]["error"] == "confirm"
    ref = r.json()["detail"]["confirm_ref"]
    assert ref.startswith("cfm_") and r.json()["detail"]["poll"].endswith(ref)
    assert issuer.records[0]["decision"] == "confirm" and issuer.records[0]["confirm"] == {"ref": ref}


def test_require_confirmed_retry_and_wait():
    issuer = FakeIssuer()
    client = app_with(make(issuer, Clock()))
    held = {**BODY, "amount": 54000}
    ref = client.post("/book", json=held, headers=headers(held)).json()["detail"]["confirm_ref"]
    issuer.confirms[ref]["decision"] = "allow"
    issuer.status["spent"] = 54000
    r = client.post("/book", json=held, headers=headers(held, **{"Warrant-Confirm": ref}))
    assert r.status_code == 200 and r.json()["ledger"] == {"ref": ref, "seq": -1, "hash": "", "confirm_ref": ref}
    assert len(issuer.redeems) == 1 and len(issuer.records) == 1
    r = client.post("/book", json=held, headers=headers(held, **{"Warrant-Confirm": ref}))
    assert r.status_code == 403 and r.json()["detail"]["error"] == "replayed"

    # on_confirm="wait": the dependency polls, and once the principal allows, redeems the confirmation itself.
    issuer = FakeIssuer()
    real_ledger = issuer._ledger

    def answer_at_once(root_id, rec):
        resp = real_ledger(root_id, rec)
        if rec["decision"] == "confirm":
            issuer.confirms[rec["confirm"]["ref"]]["decision"] = "allow"
            issuer.status["spent"] += rec["action"]["amount"]
        return resp
    issuer._ledger = answer_at_once
    client = app_with(make(issuer, Clock()), on_confirm="wait")
    r = client.post("/book", json=held, headers=headers(held))
    assert r.status_code == 200 and r.json()["decision"] == "allow" and r.json()["ledger"]["seq"] == -1
    assert len(issuer.redeems) == 1 and len(issuer.records) == 1


def test_require_maps_an_issuer_outage_to_502():
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("no route", request=request)
    v = LocalWarrantVerifier("https://warrant.example", "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots=fx.TRUSTED_ROOTS,
                             client=httpx.AsyncClient(transport=httpx.MockTransport(down)))
    r = app_with(v).post("/book", json=BODY, headers=headers(BODY))
    assert r.status_code == 502 and r.json()["detail"]["error"] == "issuer_unreachable"


def test_hosted_verifier_behaviour_is_unchanged_by_the_refactor():
    seen = []

    def hosted(request: httpx.Request) -> httpx.Response:
        import json
        body = json.loads(request.content)
        seen.append((request.url.path, body))
        if request.url.path == "/counterparties":
            return httpx.Response(200, json={"ok": True})
        decision = "confirm" if body["action"].get("amount", 0) > 50000 else "deny" if body["action"].get("amount") == 1 else "allow"
        verdict = {"decision": decision, "reason": "out_of_scope" if decision == "deny" else None, "mandate": "m", "root": "r", "hop": 2,
                   "checks": [{"step": 5, "name": "Scope", "ok": decision != "deny", "detail": "d"}]}
        return httpx.Response(200, json={"verdict": verdict, "ledger": {"ref": "led_x", "seq": 1, "hash": "h", "confirm_ref": "cfm_x", "poll": "p"}})

    v = WarrantVerifier("https://warrant.example/", "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7),
                        client=httpx.AsyncClient(transport=httpx.MockTransport(hosted)))
    client = app_with(v)
    r = client.post("/book", json=BODY, headers=headers(BODY))
    assert r.status_code == 200 and r.json() == {"booked": True, "decision": "allow", "hop": 2, "effective": None,
                                                 "ledger": {"ref": "led_x", "seq": 1, "hash": "h", "confirm_ref": "cfm_x", "poll": "p"}}
    path, sent = seen[1]
    assert seen[0][0] == "/counterparties" and seen[0][1] == {"id": "iata:SQ", "kid": AIRLINE.kid, "public_key": b64url(AIRLINE.public_key)}
    assert path == "/verify" and sent["counterparty"] == "iata:SQ" and sent["chain"] == fx.tokens(*CHAIN).split(",") and "confirm" not in sent
    assert sent["action"] == {"type": "travel:book_flight", "counterparty": "iata:SQ", "hash": action_hash(BODY), "amount": 47800, "ccy": "USD",
                              "kid": keys.farescout.kid, "sig": fx.sign_action(action_hash(BODY), keys.farescout, "iata:SQ")["sig"]}
    signed = jcs({"verify": action_hash(BODY), "counterparty": "iata:SQ", "at": sent["auth"]["at"]}).encode()
    from warrant_fastapi.local import verify_ed25519
    assert sent["auth"]["kid"] == AIRLINE.kid and verify_ed25519(sent["auth"]["sig"], signed, AIRLINE.public_key)
    r = client.post("/book", json={**BODY, "amount": 1}, headers=headers(BODY))
    assert r.status_code == 403 and r.json()["detail"] == {"error": "out_of_scope", "message": "d", "checks": [{"step": 5, "name": "Scope", "ok": False, "detail": "d"}]}
    r = client.post("/book", json={**BODY, "amount": 54000}, headers=headers(BODY, **{"Warrant-Confirm": "cfm_prev"}))
    assert r.status_code == 202 and r.json()["detail"]["confirm_ref"] == "cfm_x" and r.json()["detail"]["poll"] == "p"
    assert seen[-1][1]["confirm"] == "cfm_prev"
    assert client.post("/book", json=BODY).status_code == 401
    assert len([p for p, _ in seen if p == "/counterparties"]) == 1


async def test_a_pushed_revocation_drops_the_cached_status_only_when_the_issuer_signed_it():
    import time
    from warrant_fastapi.local import sign_json
    issuer = FakeIssuer()
    v = LocalWarrantVerifier(issuer.base, "iata:SQ", key_id=AIRLINE.kid, key_seed=fx.seed(7), trusted_roots=fx.TRUSTED_ROOTS, client=issuer.client())
    root_id = fx.TRIPWISE_ID if hasattr(fx, "TRIPWISE_ID") else "wrt_01JBQ8Z7K4TRPWSE0000000000"
    v._status_cache[root_id] = ({"status": {"id": root_id}}, time.time() + 1000)

    def push(by, **over):
        body = {"typ": "warrant/revocation", "issuer": fx.ISSUER_ID, "root": root_id, "revoked": [root_id], "at": int(time.time()), **over}
        return {**body, "sig": {"kid": by.kid, "value": sign_json(body, by.secret_key)}}

    assert await v.accept_revocation(push(keys.rogue)) is False
    assert await v.accept_revocation(push(keys.issuer, at=int(time.time()) - 3600)) is False
    assert await v.accept_revocation({"typ": "something else"}) is False
    assert root_id in v._status_cache
    assert await v.accept_revocation(push(keys.issuer)) is True
    assert root_id not in v._status_cache


def test_action_hash_keeps_json_null_like_the_other_implementations():
    # sha256 of {"a":null,"b":1}
    import hashlib
    assert action_hash({"b": 1, "a": None}) == hashlib.sha256(b'{"a":null,"b":1}').hexdigest()
