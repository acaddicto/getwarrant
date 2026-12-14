"""verify_action beyond the vectors: each check's failure modes, ES256 / passkey principals, and the ledger helpers."""
import copy
import re

import pytest

from warrant_fastapi import jcs
from warrant_fastapi.local import (MandateError, VerifyContext, build_record, canonicalize, check_attenuation, decode_mandate,
                                   der_to_raw, effective, encode_mandate, parse_rate, public_key_from_kid, record_body,
                                   record_hash, sign_json, sign_record_as_verifier, signing_payload, unb64url, validate_shape,
                                   verify_action, verify_p256, verify_record_signature, verify_signature_entry, b64url)

import wfixture as fx
from wfixture import keys


def ctx(**over) -> VerifyContext:
    return VerifyContext(**{"now": fx.NOW, "keys": fx.ALL_KEYS, "trusted_roots": fx.TRUSTED_ROOTS, "issuer_id": fx.ISSUER_ID, **over})


TRIPWISE = fx.build_tripwise()
FARESCOUT = fx.build_farescout(TRIPWISE)


def run(chain=None, action=None, status=None, **c):
    return verify_action(chain or [TRIPWISE, FARESCOUT], action or fx.action(), status or fx.issue_status(), ctx(**c))


def failed(verdict):
    return next(((c["step"], c["reason"]) for c in verdict["checks"] if not c["ok"]), None)


def reissue(mutate, **kw) -> dict:
    """A hop-1 mandate that is properly signed over a changed draft."""
    d = fx.draft()
    mutate(d)
    return fx.issue_mandate(d, **kw)


# ---- canonical form ---------------------------------------------------------------------------------------------

def test_canonicalize_keeps_null_and_jcs_default_still_drops_none():
    assert canonicalize({"prev": None, "b": [None, 1.0], "a": "x"}) == '{"a":"x","b":[null,1],"prev":null}'
    assert jcs({"prev": None, "a": "x"}) == '{"a":"x"}'


def test_number_and_key_order_match_ecmascript():
    # Values printed by packages/core canonicalize() under Node.
    nums = [1e21, 1e-7, 0.1, 1.5e-10, 100, 0.000001, 12345678901234567890, -0.0, 5e-324, 1.7976931348623157e308, 123.456, 1e20]
    assert [jcs(n) for n in nums] == ["1e+21", "1e-7", "0.1", "1.5e-10", "100", "0.000001", "12345678901234567000", "0", "5e-324",
                                      "1.7976931348623157e+308", "123.456", "100000000000000000000"]
    assert canonicalize({"\U0001F600": 1, "～": 2, "a": 3, "": 4, "é": None}) == '{"":4,"a":3,"é":null,"😀":1,"～":2}'


def test_unb64url_is_as_lenient_as_the_reference_and_no_more():
    assert unb64url("AQID") == unb64url("AQID==") == b"\x01\x02\x03"
    assert unb64url("-_8") == unb64url("+/8=") == b"\xfb\xff"
    for bad in ("AQ ID", "AQ=ID", "AQ.ID", "AQID\n"):
        with pytest.raises(ValueError):
            unb64url(bad)


# ---- check 1 ----------------------------------------------------------------------------------------------------

def test_fixture_chain_allows_and_reports_seven_checks():
    v = run()
    assert v["decision"] == "allow" and v["reason"] is None and v["ttl"] == 30
    assert [(c["step"], c["name"], c["ok"]) for c in v["checks"]] == [
        (1, "Signature chain", True), (2, "Principal binding", True), (3, "Status", True), (4, "Attenuation", True),
        (5, "Scope", True), (6, "Limits", True), (7, "Confirm threshold", True)]
    assert v["checks"][0]["detail"] == "hop 1 did:web:agents.tripwise.com → hop 2 did:web:farescout.ai"
    assert v["checks"][5]["detail"] == "47800 ≤ per_txn 60000 · 47800 ≤ total 60000"
    assert v["effective"]["limits"] == {"ccy": "USD", "total": 60000, "per_txn": 60000, "confirm_over": 50000, "confirm_on": ["travel:cancel_own_booking"]}
    assert v["effective"]["scope"]["may"] == ["travel:book_flight"] and v["effective"]["scope"]["counterparties"] == ["iata:*"]


def test_empty_chain_and_wrong_version_are_malformed():
    v = verify_action([], fx.action(), fx.issue_status(), ctx())
    assert (v["decision"], v["reason"], v["hop"], v["mandate"]) == ("deny", "malformed", 0, "")
    old = {**TRIPWISE, "ver": "0.1"}
    v = run(chain=[old], action=fx.action(by=keys.tripwise))
    assert failed(v) == (1, "malformed") and "ver must be 0.2" in v["checks"][0]["detail"]


def test_validate_shape_rules():
    assert validate_shape(TRIPWISE) == [] and validate_shape(FARESCOUT) == []
    def errs(**over):
        return validate_shape({**TRIPWISE, **over})
    assert errs(id="wrt_01JBQ8Z7K4TRPWSE000000000I") == ["id must be wrt_ + 26-char ULID"]          # I is not Crockford
    assert errs(id=TRIPWISE["id"] + "\n") == ["id must be wrt_ + 26-char ULID"]
    assert errs(limits={"total": 10}) == ["limits.ccy is required when spend limits are set"]
    assert errs(limits={"ccy": "USD", "total": 10, "per_txn": 11}) == ["limits.per_txn cannot exceed limits.total"]
    assert errs(limits={"ccy": "USD", "total": 1.5}) == ["limits.total must be a non-negative integer"]
    assert errs(limits={"ccy": "USD", "total": None}) == ["limits.total must be a non-negative integer"]
    assert errs(limits={"ccy": "USD", "total": True}) == ["limits.total must be a non-negative integer"]
    assert errs(delegation={"max_depth": 5, "attenuate": True}) == ["delegation.max_depth must be an integer 0..4"]
    assert errs(delegation={"max_depth": 1, "attenuate": 1}) == ["delegation.attenuate must be true"]
    assert errs(exp=TRIPWISE["nbf"] + 91 * 86400) == ["mandate lifetime cannot exceed 90 days"]
    assert errs(revocation="http://evil.example/r") == ["revocation must be an https URL"]
    assert errs(ledger="http://localhost:8787/l/x") == []
    assert errs(scope={"may": [], "counterparties": ["*"]}) == ["scope.may must be a non-empty list"]
    assert errs(sig=None) == ["sig must be an array"]
    with pytest.raises(MandateError):
        decode_mandate(encode_mandate({**TRIPWISE, "ver": "0.1"}))
    with pytest.raises(MandateError):
        decode_mandate("wrt.!!!")


def test_tampered_mandate_is_a_bad_signature():
    t = copy.deepcopy(TRIPWISE)
    t["limits"]["per_txn"] = 60001
    v = run(chain=[t], action=fx.action(by=keys.tripwise))
    assert failed(v) == (1, "bad_signature") and v["checks"][0]["detail"] == "hop 1 signature 0 (principal) does not verify"


def test_issuer_cosignature_is_required_and_checked():
    t = copy.deepcopy(TRIPWISE)
    t["sig"][1]["value"] = t["sig"][0]["value"]
    assert run(chain=[t], action=fx.action(by=keys.tripwise))["checks"][0]["detail"] == "hop 1 signature 1 (issuer) does not verify"
    t["sig"] = t["sig"][:1]
    assert failed(run(chain=[t], action=fx.action(by=keys.tripwise))) == (1, "bad_signature")
    unknown_issuer = fx.issue_mandate(issuer_key=keys.rogue)       # co-signed by a key no directory vouches for as issuer…
    v = run(chain=[unknown_issuer], action=fx.action(by=keys.tripwise), keys={k: p for k, p in fx.ALL_KEYS.items() if k != keys.rogue.kid})
    assert failed(v) == (1, "bad_signature")


def test_principal_signature_kid_must_be_the_principal_key():
    t = copy.deepcopy(TRIPWISE)
    t["sig"][0]["kid"] = keys.rogue.kid
    v = run(chain=[t], action=fx.action(by=keys.tripwise))
    assert v["checks"][0]["detail"] == "principal signature kid does not match principal.key"


def test_hop1_with_a_parent_and_broken_sub_mandate_links_are_bad_chain():
    assert failed(run(chain=[{**TRIPWISE, "parent": None}], action=fx.action(by=keys.tripwise))) == (1, "bad_chain")
    other = fx.issue_mandate(mandate_id="wrt_01JBQ8Z7K4TRPWSE0000000001")
    assert failed(run(chain=[other, FARESCOUT])) == (1, "bad_chain")
    short = {**FARESCOUT, "sig": FARESCOUT["sig"][1:]}
    assert run(chain=[TRIPWISE, short])["checks"][0]["detail"] == "hop 2 must carry exactly one more signature than its parent"
    swapped = copy.deepcopy(FARESCOUT)
    swapped["sig"][1]["value"] = swapped["sig"][0]["value"]
    assert run(chain=[TRIPWISE, swapped])["checks"][0]["detail"] == "hop 2 signature 1 differs from parent"


def test_sub_mandate_must_be_signed_by_the_parent_agent():
    by_rogue = fx.delegate(TRIPWISE, keys.rogue, {"agent": FARESCOUT["agent"], "scope": FARESCOUT["scope"], "limits": FARESCOUT["limits"]})
    v = run(chain=[TRIPWISE, by_rogue])
    assert failed(v) == (1, "bad_signature") and v["checks"][0]["detail"] == "hop 2 must be signed by did:web:agents.tripwise.com"
    wider = copy.deepcopy(FARESCOUT)
    wider["limits"]["total"] = 150000
    assert run(chain=[TRIPWISE, wider])["checks"][0]["detail"] == "hop 2 agent signature does not verify"


def test_action_must_be_signed_by_the_acting_agent_for_this_counterparty_and_hash():
    assert failed(run(action=fx.action(by=keys.tripwise))) == (1, "bad_signature")     # parent agent is not the acting agent
    assert failed(run(action={**fx.action(), "hash": "00" * 32})) == (1, "bad_signature")
    assert failed(run(action={**fx.action(counterparty="iata:QF"), "counterparty": "iata:SQ"})) == (1, "bad_signature")
    assert failed(run(keys={k: p for k, p in fx.ALL_KEYS.items() if k != keys.farescout.kid})) == (1, "bad_signature")


def test_keys_may_be_a_callable_and_self_describing_principal_keys_need_no_entry():
    directory = {k: p for k, p in fx.ALL_KEYS.items() if not k.startswith("key:")}
    assert run(keys=lambda kid: directory.get(kid))["decision"] == "allow"
    assert public_key_from_kid(keys.principal.kid) == ("EdDSA", keys.principal.public_key)
    assert public_key_from_kid(fx.PASSKEY_KID)[0] == "ES256" and len(public_key_from_kid(fx.PASSKEY_KID)[1]) == 33
    assert public_key_from_kid("passkey:c2a7") is None and public_key_from_kid("key:AAAA") is None and public_key_from_kid("p256:" + "A" * 44) is None


# ---- check 2 ----------------------------------------------------------------------------------------------------

def with_assertion(assertion: str) -> dict:
    return reissue(lambda d: d["principal"].update(assertion=assertion))


def assertion(by=keys.root, **over) -> str:
    a = {"root": fx.ROOT_ID, "sub": "pw_7f31c2a9", "aud": fx.ISSUER_ID, "level": "high", "iat": fx.T0 - 86400, "exp": fx.T0 + 86400, **over}
    return fx.issue_root_assertion(a, by)


@pytest.mark.parametrize("token,detail", [
    ("no-dot-here", "assertion unparseable"),
    ("!!!.AAAA", "assertion unparseable"),
    (assertion(root="aadhaar"), "root aadhaar not trusted by this counterparty"),
    (assertion(by=keys.rogue), "assertion signature does not verify"),
    (assertion(sub="pw_someone_else"), "assertion does not name this principal"),
    (assertion(aud="did:web:other-issuer.example"), "assertion scoped to did:web:other-issuer.example, not did:web:warrant.example"),
    (assertion(exp=fx.NOW - 61), "assertion expired"),
    (assertion(level="low"), "assurance low below required substantial"),
])
def test_principal_binding_failures(token, detail):
    v = run(chain=[with_assertion(token)], action=fx.action(by=keys.tripwise))
    assert failed(v) == (2, "principal_unverified") and v["checks"][-1]["detail"] == detail


def test_assurance_levels_and_untrusted_root():
    low = with_assertion(assertion(level="low"))
    assert run(chain=[low], action=fx.action(by=keys.tripwise, type="travel:search", amount=None, ccy=None))["decision"] == "allow"
    v = run(chain=[TRIPWISE], action=fx.action(by=keys.tripwise, type="travel:search", amount=None, ccy=None), min_level=lambda a: "high")
    assert v["decision"] == "allow" and v["checks"][1]["detail"] == "eudi-wallet · high"
    assert failed(run(chain=[with_assertion(assertion(level="substantial"))], action=fx.action(by=keys.tripwise), min_level=lambda a: "high")) == (2, "principal_unverified")
    assert failed(run(trusted_roots={})) == (2, "principal_unverified")
    assert run(chain=[with_assertion(assertion(exp=fx.NOW - 60))], action=fx.action(by=keys.tripwise))["decision"] == "allow"  # inside the skew


# ---- check 3 ----------------------------------------------------------------------------------------------------

def test_status_must_come_from_the_mandates_issuer():
    v = run(status=fx.issue_status(by=keys.rogue))
    assert failed(v) == (3, "stale") and v["checks"][-1]["detail"] == "status not signed by the mandate's issuer"
    assert run(status=fx.issue_status(by=keys.issuer_next))["decision"] == "allow"                  # rotated key, same issuer
    v = run(status=fx.issue_status(by=keys.issuer_next), keys={k: p for k, p in fx.ALL_KEYS.items() if k != keys.issuer_next.kid})
    assert v["checks"][-1]["detail"] == "status signature does not verify"                          # …only if the resolver vouches for it
    forged = fx.issue_status(by=keys.rogue)
    forged["kid"] = keys.issuer.kid
    assert run(status=forged)["checks"][-1]["detail"] == "status signature does not verify"
    edited = fx.issue_status()
    edited["status"]["spent"] = 1
    assert failed(run(status=edited)) == (3, "stale")


@pytest.mark.parametrize("over,reason,detail", [
    ({"id": fx.FARESCOUT_ID}, "stale", f"status is for {fx.FARESCOUT_ID}, not tree root {fx.TRIPWISE_ID}"),
    ({"ttl": 301}, "stale", "ttl 301 exceeds 300"),
    ({"asof": fx.NOW - 91}, "stale", "status is 91s old, ttl 30"),
    ({"status": "revoked", "reason": "principal"}, "revoked", "revoked: principal"),
    ({"status": "suspended"}, "revoked", "suspended"),
    ({"status": "expired"}, "expired", "issuer reports expired"),
])
def test_status_failures(over, reason, detail):
    v = run(status=fx.issue_status(**over))
    assert failed(v) == (3, reason) and v["checks"][-1]["detail"] == detail


def test_validity_window_with_clock_skew():
    assert run(status=fx.issue_status(asof=fx.NOW - 90))["decision"] == "allow"
    early = fx.T0 - 61
    assert failed(run(now=early, status=fx.issue_status(asof=early))) == (3, "not_yet_valid")
    assert run(chain=[TRIPWISE], action=fx.action(by=keys.tripwise), now=fx.T0 - 60, status=fx.issue_status(asof=fx.T0 - 60))["decision"] == "allow"
    late = TRIPWISE["exp"] + 61
    v = run(now=late, status=fx.issue_status(asof=late))
    assert failed(v) == (3, "expired") and v["checks"][-1]["detail"] == f"hop 1 expired at {TRIPWISE['exp']}"


# ---- checks 4 and 5 ---------------------------------------------------------------------------------------------

def sub(**over) -> dict:
    child = {"agent": FARESCOUT["agent"], "scope": copy.deepcopy(FARESCOUT["scope"]), "limits": copy.deepcopy(FARESCOUT["limits"])}
    for path, value in over.items():
        a, b = path.split("__")
        if value is None:
            child[a].pop(b, None)
        else:
            child[a][b] = value
    return fx.delegate(TRIPWISE, keys.tripwise, child)


@pytest.mark.parametrize("over,detail", [
    ({"scope__may": ["travel:book_flight", "payments:refund"]}, "hop 2: scope.may: payments:refund not in parent may"),
    ({"scope__may_not": ["payments:change_method"]}, "hop 2: scope.may_not: child dropped travel:book_for_others"),
    ({"scope__counterparties": ["api:airbnb.com"]}, "hop 2: scope.counterparties: api:airbnb.com not covered by parent"),
    ({"limits__total": 150001}, "hop 2: limits.total: 150001 exceeds parent remaining 150000"),
    ({"limits__total": None}, "hop 2: limits.total: child must set total when parent has one"),
    ({"limits__total": 70000, "limits__per_txn": 60001}, "hop 2: limits.per_txn: 60001 > parent 60000"),
    ({"limits__ccy": "EUR"}, "hop 2: limits.ccy: EUR differs from parent USD"),
    ({"limits__confirm_over": 50001}, "hop 2: limits.confirm_over: 50001 > parent 50000"),
    ({"limits__confirm_over": None}, "hop 2: limits.confirm_over: child must keep a threshold when parent has one"),
    ({"limits__confirm_on": []}, "hop 2: limits.confirm_on: child dropped travel:cancel_own_booking"),
])
def test_widened_sub_mandates_are_denied_at_check_4(over, detail):
    v = run(chain=[TRIPWISE, sub(**over)])
    assert failed(v) == (4, "widened") and v["checks"][-1]["detail"] == detail


def test_attenuation_of_depth_window_and_spent():
    assert check_attenuation(TRIPWISE, FARESCOUT) == []
    assert check_attenuation(TRIPWISE, FARESCOUT, parent_spent=100000) == ["limits.total: 60000 exceeds parent remaining 50000"]
    assert check_attenuation(TRIPWISE, {**FARESCOUT, "delegation": {"max_depth": 2, "attenuate": True}}) == ["delegation.max_depth: must be 1, got 2"]
    assert check_attenuation(TRIPWISE, {**FARESCOUT, "exp": TRIPWISE["exp"] + 1, "nbf": TRIPWISE["nbf"] - 1}) == ["nbf: earlier than parent", "exp: later than parent"]
    assert check_attenuation(TRIPWISE, {**FARESCOUT, "ledger": "https://elsewhere.example/l/x"}) == ["ledger: must be identical to parent"]
    no_spend = reissue(lambda d: d.update(limits={}))
    child = fx.delegate(no_spend, keys.tripwise, {"agent": FARESCOUT["agent"], "scope": FARESCOUT["scope"], "limits": {"ccy": "USD", "total": 5, "per_txn": 5}})
    assert check_attenuation(no_spend, child) == ["limits: parent grants no spending authority; child cannot add any"]


def test_effective_is_the_intersection():
    e = effective([TRIPWISE, FARESCOUT])
    assert e["nbf"] == fx.T0 + 60 and e["exp"] == TRIPWISE["exp"]
    assert e["scope"]["may_not"] == TRIPWISE["scope"]["may_not"]
    assert effective([TRIPWISE])["limits"] == TRIPWISE["limits"]
    rated = effective([TRIPWISE, {**FARESCOUT, "limits": {**FARESCOUT["limits"], "rate": "2/1h", "total": 10}}])
    assert rated["limits"]["rate"] == "2/1h" and rated["limits"]["total"] == 10


def test_scope_failures():
    hop1 = dict(chain=[TRIPWISE], action=fx.action(by=keys.tripwise, type="payments:change_method", amount=None, ccy=None))
    assert run(**hop1)["checks"][-1]["detail"] == "payments:change_method is refused by may_not (payments:change_method)"
    v = run(chain=[TRIPWISE], action=fx.action(by=keys.tripwise, type="travel:rent_car"))
    assert failed(v) == (5, "out_of_scope") and v["checks"][-1]["detail"] == "travel:rent_car is not in effective may"
    v = run(chain=[TRIPWISE], action=fx.action(by=keys.tripwise, counterparty="api:airbnb.com"))
    assert v["checks"][-1]["detail"] == "counterparty api:airbnb.com not in effective counterparties"
    wild = reissue(lambda d: d["scope"].update(may=["travel:*"], may_not=[]))
    assert run(chain=[wild], action=fx.action(by=keys.tripwise, type="travel:rent_car"))["decision"] == "allow"
    assert failed(run(chain=[wild], action=fx.action(by=keys.tripwise, type="travelling:x"))) == (5, "out_of_scope")


# ---- checks 6 and 7 ---------------------------------------------------------------------------------------------

def test_limit_failures():
    def detail(**kw):
        v = run(**kw)
        assert failed(v)[0] == 6
        return failed(v)[1], v["checks"][-1]["detail"]
    assert detail(action=fx.action(amount=60001)) == ("over_limit", "60001 > per_txn 60000")
    assert detail(status=fx.issue_status(spent=20000)) == ("over_limit", "spent 20000 + 47800 > total 60000")
    assert detail(action=fx.action(ccy="EUR")) == ("over_limit", "currency EUR is not mandate currency USD")
    assert detail(action=fx.action(amount=-1)) == ("malformed", "amount must be a non-negative integer in minor units")
    assert detail(action=fx.action(amount=10.5)) == ("malformed", "amount must be a non-negative integer in minor units")
    assert detail(action={**fx.action(), "amount": None}) == ("malformed", "amount must be a non-negative integer in minor units")
    assert detail(action={**fx.action(), "amount": True}) == ("malformed", "amount must be a non-negative integer in minor units")
    no_spend = reissue(lambda d: d.update(limits={}))
    assert detail(chain=[no_spend], action=fx.action(by=keys.tripwise)) == ("over_limit", "mandate grants no spending authority")
    assert run(chain=[no_spend], action=fx.action(by=keys.tripwise, type="travel:search", amount=None, ccy=None))["checks"][5]["detail"] == "no amount"


def test_rate_is_enforced_only_when_a_count_is_supplied():
    assert parse_rate("20/1h") == (20, 3600) and parse_rate("3/2d") == (3, 172800) and parse_rate("20 per hour") is None
    rated = reissue(lambda d: d["limits"].update(rate="2/1h"))
    act = fx.action(by=keys.tripwise)
    assert run(chain=[rated], action=act)["decision"] == "allow"
    assert run(chain=[rated], action=act, recent_action_count=1)["decision"] == "allow"
    v = run(chain=[rated], action=act, recent_action_count=2)
    assert failed(v) == (6, "over_limit") and v["checks"][-1]["detail"] == "rate 2/1h exhausted"


def test_confirm_threshold_and_confirm_on():
    v = run(action=fx.action(amount=54000))
    assert v["decision"] == "confirm" and v["reason"] is None and v["checks"][-1]["detail"] == "54000 > confirm_over 50000"
    assert run(action=fx.action(amount=50000))["checks"][-1]["detail"] == "under threshold"
    v = run(chain=[TRIPWISE], action=fx.action(by=keys.tripwise, type="travel:cancel_own_booking", amount=0))
    assert v["decision"] == "confirm" and v["checks"][-1]["detail"] == "travel:cancel_own_booking ∈ confirm_on"


def test_confirmed_hash_allows_and_does_not_count_the_amount_twice():
    act = fx.action(amount=54000)
    # The principal's reply already added 54000 to the tree's spend.
    v = run(action=act, status=fx.issue_status(spent=54000), confirmed_hash=act["hash"])
    assert v["decision"] == "allow"
    assert v["checks"][5]["detail"] == "54000 ≤ per_txn 60000 · 54000 ≤ total 60000"
    assert v["checks"][6]["detail"] == "already confirmed by the principal for this exact action"
    # Without the confirmation, or with one for another action, the same request is over the total.
    assert failed(run(action=act, status=fx.issue_status(spent=54000))) == (6, "over_limit")
    assert failed(run(action=act, status=fx.issue_status(spent=54000), confirmed_hash="ab" * 32)) == (6, "over_limit")
    # A confirmation does not lift per_txn or the total.
    assert failed(run(action=fx.action(amount=60001), status=fx.issue_status(spent=60001), confirmed_hash=act["hash"])) == (6, "over_limit")
    assert failed(run(action=act, status=fx.issue_status(spent=120000), confirmed_hash=act["hash"])) == (6, "over_limit")


def test_input_the_reference_would_throw_on_raises_malformed():
    no_limits = fx.build_unsigned({k: v for k, v in fx.draft().items() if k != "limits"})
    no_limits = fx.co_sign(no_limits, {"alg": "EdDSA", "value": sign_json(signing_payload(no_limits, 0), keys.principal.secret_key)})
    with pytest.raises(MandateError):
        run(chain=[no_limits], action=fx.action(by=keys.tripwise))
    with pytest.raises(MandateError):
        run(action={k: v for k, v in fx.action().items() if k != "kid"})


# ---- ES256 and passkeys -----------------------------------------------------------------------------------------

def passkey_run(mandate, **c):
    return run(chain=[mandate], action=fx.action(by=keys.tripwise), **c)


def test_plain_es256_principal_verifies_through_the_whole_verifier():
    unsigned = fx.build_unsigned(fx.passkey_draft())
    payload = canonicalize(signing_payload(unsigned, 0)).encode()
    for opts in ({}, {"der": True}, {"high_s": True}, {"high_s": False}, {"der": True, "high_s": True}):
        m = fx.co_sign(unsigned, {"alg": "ES256", "value": fx.p256_sign(payload, **opts)})
        assert m["sig"][0]["alg"] == "ES256" and m["sig"][0]["kid"] == fx.PASSKEY_KID
        assert passkey_run(m)["decision"] == "allow", opts
    m = fx.co_sign(unsigned, {"alg": "ES256", "value": fx.p256_sign(payload + b" ")})
    assert failed(passkey_run(m)) == (1, "bad_signature")
    mislabelled = fx.co_sign(unsigned, {"alg": "EdDSA", "value": fx.p256_sign(payload)})
    assert failed(passkey_run(mislabelled)) == (1, "bad_signature")


def test_webauthn_principal_signature_valid():
    m = fx.passkey_mandate()
    assert "webauthn" in m["sig"][0]
    assert passkey_run(m)["decision"] == "allow"                                           # no origin expectations
    assert passkey_run(m, webauthn={"origin": fx.ORIGIN, "rp_id": fx.RP})["decision"] == "allow"
    assert passkey_run(fx.passkey_mandate(der=True), webauthn={"origin": fx.ORIGIN, "rp_id": fx.RP})["decision"] == "allow"
    assert passkey_run(fx.passkey_mandate(high_s=True))["decision"] == "allow"
    assert passkey_run(fx.passkey_mandate(high_s=False, der=True))["decision"] == "allow"


def test_webauthn_wrong_origin():
    m = fx.passkey_mandate(origin="https://evil.example")
    v = passkey_run(m, webauthn={"origin": fx.ORIGIN})
    assert failed(v) == (1, "bad_signature") and v["checks"][0]["detail"] == "hop 1 signature 0 (principal) does not verify"
    assert passkey_run(m)["decision"] == "allow"            # a counterparty that pins nothing still gets the challenge binding
    assert failed(passkey_run(fx.passkey_mandate(), webauthn={"origin": "https://other.example", "rp_id": fx.RP})) == (1, "bad_signature")


def test_webauthn_wrong_rp_id():
    m = fx.passkey_mandate(rp="evil.example")
    assert failed(passkey_run(m, webauthn={"rp_id": fx.RP})) == (1, "bad_signature")
    assert failed(passkey_run(m, webauthn={"origin": fx.ORIGIN, "rp_id": fx.RP})) == (1, "bad_signature")
    assert passkey_run(m, webauthn={"origin": fx.ORIGIN})["decision"] == "allow"


def test_webauthn_challenge_mismatch():
    unsigned = fx.build_unsigned(fx.passkey_draft())
    payload = signing_payload(unsigned, 0)
    other = {**payload, "limits": {**payload["limits"], "per_txn": 999999}}
    m = fx.co_sign(unsigned, fx.webauthn_sign(other))       # a genuine passkey signature, over a different mandate
    assert failed(passkey_run(m)) == (1, "bad_signature")
    tampered = copy.deepcopy(fx.passkey_mandate())          # and the issued mandate cannot be edited afterwards
    tampered["limits"]["per_txn"] = 59999
    assert failed(passkey_run(tampered)) == (1, "bad_signature")


def test_webauthn_type_user_presence_and_envelope_rules():
    assert failed(passkey_run(fx.passkey_mandate(typ="webauthn.create"))) == (1, "bad_signature")
    assert failed(passkey_run(fx.passkey_mandate(user_present=False))) == (1, "bad_signature")
    pk = public_key_from_kid(fx.PASSKEY_KID)[1]
    reply = {"confirm": "cfm_x", "mandate": fx.TRIPWISE_ID, "action_hash": "ab" * 32, "amount": 54000, "reply": "allow"}
    entry = {"by": "principal", "kid": fx.PASSKEY_KID, **fx.webauthn_sign(reply)}
    assert verify_signature_entry(entry, reply, pk, {"origin": fx.ORIGIN, "rp_id": fx.RP}) is True
    assert verify_signature_entry(entry, {**reply, "reply": "deny"}, pk) is False
    short = {**entry, "webauthn": {**entry["webauthn"], "authenticatorData": b64url(unb64url(entry["webauthn"]["authenticatorData"])[:36])}}
    assert verify_signature_entry(short, reply, pk) is False
    assert verify_signature_entry({**entry, "webauthn": {"authenticatorData": "AAAA", "clientDataJSON": b64url(b"null")}}, reply, pk) is False
    # An EdDSA entry must not carry a webauthn envelope at all, even an empty one.
    ed = {"by": "principal", "alg": "EdDSA", "kid": keys.principal.kid, "value": sign_json(reply, keys.principal.secret_key)}
    assert verify_signature_entry(ed, reply, keys.principal.public_key) is True
    assert verify_signature_entry({**ed, "webauthn": {}}, reply, keys.principal.public_key) is False
    assert verify_signature_entry({**ed, "alg": "RS256"}, reply, keys.principal.public_key) is False


def test_der_reader_and_p256_edge_cases():
    raw = bytes((i * 5 + 1) % 256 for i in range(64))
    def der_int(b):
        b = b.lstrip(b"\x00") or b"\x00"
        b = b"\x00" + b if b[0] & 0x80 else b
        return bytes([0x02, len(b)]) + b
    body = der_int(raw[:32]) + der_int(raw[32:])
    assert der_to_raw(bytes([0x30, len(body)]) + body) == raw
    pk = public_key_from_kid(fx.PASSKEY_KID)[1]
    assert verify_p256(fx.p256_sign(b"m"), b"m", pk) and not verify_p256(fx.p256_sign(b"m"), b"n", pk)
    for junk in ("", "AAAA", b64url(bytes(64)), b64url(b"\x30\x00"), "not base64 !", None):
        assert verify_p256(junk, b"m", pk) is False
    assert verify_p256(fx.p256_sign(b"m"), b"m", keys.principal.public_key) is False      # not a P-256 point


# ---- ledger -----------------------------------------------------------------------------------------------------

FIXED_RECORD = {
    "ref": "led_01JBQA0000000000000000000A", "prev": None, "mandate": {"id": fx.FARESCOUT_ID, "root": fx.TRIPWISE_ID}, "hop": 2,
    "agent": "did:web:farescout.ai", "counterparty": "iata:SQ",
    "action": {"type": "travel:book_flight", "amount": 47800, "ccy": "USD", "hash": fx.ACTION_HASH},
    "decision": "allow", "reason": None, "status_asof": 1793613120, "at": 1793613130000,
    "sig": {"agent": "LGEzk5hQsvu33NCvOyoypLuT9cc33MyGktwHRrafjMogd6rjsbeSr-OWjEBWhnqXPX2JJsrbPgs0WJ_leEgICg"},
}
# Printed by packages/core under Node (npx tsx) for the same records and keys.airline: recordHash(), signRecordAsVerifier().
TS_HASH_1 = "fe567b79130496ef9e02c22bb4d070aef1d030f873bc62aff749ec9f72178de7"
TS_VERIFIER_SIG_1 = "did:web:singaporeair.com#verifier:idN75UGQGJgSvLJMSS6nCrj5l4GdSeHjIBtvLig3tZVo6yOaID2Mep1_sz65f1x9swfl2u7y7Cuj80KotUaxCg"
TS_HASH_2 = "2c1699e62ee64079e409dcbddd8cd3a683bb1ab11c2dd5ecb16fc632203515e9"
TS_REDEEM_SIG = "KqyIJNw-HMBNmDq3GLxlyTwGTeFOnL3wgoUPdcJ6NhsfvTFxnhSzPw3iLQ1GgkLEChzgc_BydJ0dqe2b1dlQDg"


def test_record_hash_and_verifier_signature_match_the_typescript_reference():
    assert FIXED_RECORD["sig"]["agent"] == fx.action()["sig"]
    assert '"prev":null' in canonicalize(record_body(FIXED_RECORD)) and '"reason":null' in canonicalize(record_body(FIXED_RECORD))
    assert record_hash(FIXED_RECORD) == TS_HASH_1
    signed = sign_record_as_verifier(FIXED_RECORD, keys.airline)
    assert signed["sig"] == {"agent": FIXED_RECORD["sig"]["agent"], "verifier": TS_VERIFIER_SIG_1}
    assert record_hash(signed) == TS_HASH_1                 # the verifier's and issuer's signatures are not part of the body
    assert record_hash({**signed, "sig": {**signed["sig"], "issuer": "did:web:warrant.example#k1:xxxx"}}) == TS_HASH_1
    # A chained deny with no amount: prev is a hash, reason a string, amount and ccy absent.
    second = {**FIXED_RECORD, "ref": "led_01JBQA0000000000000000000B", "prev": TS_HASH_1, "decision": "deny", "reason": "out_of_scope",
              "action": {"type": "travel:search", "hash": fx.ACTION_HASH}}
    assert record_hash(second) == TS_HASH_2
    assert sign_json({"redeem": "cfm_01JBQA0000000000000000000C"}, keys.airline.secret_key) == TS_REDEEM_SIG


def test_build_record_shapes():
    verdict = run()
    rec = build_record(verdict=verdict, chain=[TRIPWISE, FARESCOUT], action=fx.action(), status=fx.issue_status(), counterparty="iata:SQ",
                       prev=None, at_ms=1793613130000)
    assert re.fullmatch(r"led_[0-9A-HJKMNP-TV-Z]{26}", rec["ref"])
    assert {**rec, "ref": FIXED_RECORD["ref"]} == FIXED_RECORD
    assert "confirm" not in rec
    signed = sign_record_as_verifier(rec, keys.airline)
    assert verify_record_signature(signed["sig"]["verifier"], signed, fx.ALL_KEYS)
    assert not verify_record_signature(signed["sig"]["verifier"], {**signed, "hop": 1}, fx.ALL_KEYS)
    assert not verify_record_signature(signed["sig"]["verifier"], signed, {})
    held = build_record(verdict=run(action=fx.action(amount=54000)), chain=[TRIPWISE, FARESCOUT], action=fx.action(amount=54000),
                        status=fx.issue_status(), counterparty="iata:SQ", prev=TS_HASH_1)
    assert held["decision"] == "confirm" and held["confirm"]["ref"].startswith("cfm_") and held["prev"] == TS_HASH_1
    no_amount = fx.action(by=keys.tripwise, type="payments:change_method", amount=None, ccy=None)
    denied = build_record(verdict=run(chain=[TRIPWISE], action=no_amount), chain=[TRIPWISE], action=no_amount, status=fx.issue_status(),
                          counterparty="iata:SQ", prev=None)
    assert denied["action"] == {"type": "payments:change_method", "hash": fx.ACTION_HASH} and denied["reason"] == "out_of_scope" and denied["hop"] == 1
