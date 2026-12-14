"""The published conformance vectors: every case must come out as the TypeScript reference decided it."""
import json
from pathlib import Path

import pytest

from warrant_fastapi.local import VerifyContext, decode_mandate, encode_mandate, unb64url, verify_action

import wfixture as fx

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "vectors" / "v0.2.json").read_text())
CONTEXT = VECTORS["context"]
MANDATES = {m["id"]: m for m in (VECTORS["mandates"]["tripwise"], VECTORS["mandates"]["farescout"])}


def context() -> VerifyContext:
    return VerifyContext(
        now=CONTEXT["now"],
        keys={kid: unb64url(pk) for kid, pk in CONTEXT["keys"].items()},
        trusted_roots={rid: unb64url(r["public_key"]) for rid, r in CONTEXT["trusted_roots"].items()},
        issuer_id=CONTEXT["issuer_id"],
    )


def test_there_are_thirteen_cases():
    assert len(VECTORS["cases"]) == 13


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_vector(case):
    verdict = verify_action([MANDATES[i] for i in case["chain"]], case["action"], case["status"], context())
    failed = next((c["step"] for c in verdict["checks"] if not c["ok"]), None)
    assert {"decision": verdict["decision"], "reason": verdict["reason"], "failed_step": failed} == case["expect"]
    assert [c["step"] for c in verdict["checks"]] == list(range(1, len(verdict["checks"]) + 1))
    assert ("effective" in verdict) == (verdict["decision"] != "deny")
    assert verdict["hop"] == len(case["chain"]) and verdict["mandate"] == case["chain"][-1] and verdict["root"] == case["chain"][0]


def test_mandate_tokens_round_trip():
    for name in ("tripwise", "farescout"):
        assert encode_mandate(VECTORS["mandates"][name]) == VECTORS["mandates"][name + "_token"]
        assert decode_mandate(VECTORS["mandates"][name + "_token"]) == VECTORS["mandates"][name]


def test_python_fixture_builds_the_same_mandates_as_the_reference():
    # Ed25519 is deterministic, so issuing with the same seeds must reproduce the vectors byte for byte.
    tripwise = fx.build_tripwise()
    assert tripwise == VECTORS["mandates"]["tripwise"]
    assert fx.build_farescout(tripwise) == VECTORS["mandates"]["farescout"]
    assert fx.action() == VECTORS["cases"][0]["action"]
    assert fx.issue_status() == VECTORS["cases"][0]["status"]
    assert fx.ALL_KEYS == {kid: unb64url(pk) for kid, pk in CONTEXT["keys"].items()}
