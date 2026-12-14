"""Test-only helpers: the issuing side of Warrant (mandates, sub-mandates, root assertions, statuses, action
signatures, passkey signatures) and a fake issuer. A port of packages/core/test/fixture.ts, with the same
deterministic seeds, so what is built here is byte-identical to the published vectors.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Optional

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from warrant_fastapi.local import (KeyPair, b64url, canonicalize, encode_mandate, key_pair_from_seed, record_body, record_hash,
                                   sign, sign_json, signing_payload, unb64url, verify_json, webauthn_challenge)

P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def seed(n: int) -> bytes:
    return bytes((i * 7 + n * 13) % 256 for i in range(32))


ISSUER_ID = "did:web:warrant.example"
ISSUER_BASE = "https://warrant.example"
ROOT_ID = "eudi-wallet"
T0 = 1793613000
NOW = T0 + 130
TRIPWISE_ID = "wrt_01JBQ8Z7K4TRPWSE0000000000"
FARESCOUT_ID = "wrt_01JBQ9F3M2FARESCT000000000"
ACTION_HASH = "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"


def _principal() -> KeyPair:
    k = key_pair_from_seed("", seed(1))
    return KeyPair("key:" + b64url(k.public_key), k.public_key, k.secret_key)


class keys:
    principal = _principal()
    issuer = key_pair_from_seed(f"{ISSUER_ID}#k1", seed(2))
    issuer_next = key_pair_from_seed(f"{ISSUER_ID}#k2", seed(8))
    root = key_pair_from_seed("eudi-wallet:signer-1", seed(3))
    tripwise = key_pair_from_seed("did:web:agents.tripwise.com#k1", seed(4))
    farescout = key_pair_from_seed("did:web:farescout.ai#k1", seed(5))
    rogue = key_pair_from_seed("did:web:rogue.example#k1", seed(6))
    airline = key_pair_from_seed("did:web:singaporeair.com#verifier", seed(7))


ALL_KEYS = {k.kid: k.public_key for k in vars(keys).values() if isinstance(k, KeyPair)}
TRUSTED_ROOTS = {ROOT_ID: keys.root.public_key}


def issue_root_assertion(assertion: dict, root_key: KeyPair) -> str:
    return b64url(canonicalize(assertion).encode()) + "." + sign_json(assertion, root_key.secret_key)


ASSERTION = issue_root_assertion(
    {"root": ROOT_ID, "sub": "pw_7f31c2a9", "aud": ISSUER_ID, "level": "high", "iat": T0 - 86400 * 49, "exp": T0 + 86400 * 365}, keys.root)


def draft(**over: Any) -> dict:
    d = {
        "principal": {"root": ROOT_ID, "sub": "pw_7f31c2a9", "key": keys.principal.kid, "assertion": ASSERTION},
        "agent": {"did": "did:web:agents.tripwise.com", "runtime": "attest:2026.11.1"},
        "scope": {
            "may": ["travel:search", "travel:book_flight", "travel:book_hotel", "travel:cancel_own_booking"],
            "may_not": ["payments:change_method", "travel:book_for_others", "identity:share_documents"],
            "counterparties": ["iata:*", "api:booking.com", "api:expedia.com"],
        },
        "limits": {"ccy": "USD", "total": 150000, "per_txn": 60000, "confirm_over": 50000, "confirm_on": ["travel:cancel_own_booking"]},
        "delegation": {"max_depth": 2, "attenuate": True},
        "nbf": T0,
        "exp": T0 + 7 * 86400,
    }
    d.update(over)
    return d


def build_unsigned(d: dict, mandate_id: str = TRIPWISE_ID, issuer_base: str = ISSUER_BASE) -> dict:
    return {"typ": "warrant/mandate", "ver": "0.2", "id": mandate_id, **d,
            "revocation": f"{issuer_base}/r/{mandate_id}", "ledger": f"{issuer_base}/l/{mandate_id}", "sig": []}


def co_sign(unsigned: dict, principal_sig: dict, issuer_key: KeyPair = keys.issuer) -> dict:
    """Attach the principal's signature entry ({alg, value, webauthn?}) and the issuer's co-signature. No checks."""
    sig0 = {"by": "principal", "alg": principal_sig["alg"], "kid": unsigned["principal"]["key"], "value": principal_sig["value"]}
    if "webauthn" in principal_sig:
        sig0["webauthn"] = principal_sig["webauthn"]
    with_principal = {**unsigned, "sig": [sig0]}
    sig1 = {"by": "issuer", "alg": "EdDSA", "kid": issuer_key.kid, "value": sign_json(signing_payload(with_principal, 1), issuer_key.secret_key)}
    return {**with_principal, "sig": [sig0, sig1]}


def issue_mandate(d: Optional[dict] = None, mandate_id: str = TRIPWISE_ID, principal_key: KeyPair = keys.principal,
                  issuer_key: KeyPair = keys.issuer, issuer_base: str = ISSUER_BASE) -> dict:
    unsigned = build_unsigned(d or draft(), mandate_id, issuer_base)
    return co_sign(unsigned, {"alg": "EdDSA", "value": sign_json(signing_payload(unsigned, 0), principal_key.secret_key)}, issuer_key)


def delegate(parent: dict, agent_key: KeyPair, child: dict, mandate_id: str = FARESCOUT_ID, now_s: int = T0 + 60) -> dict:
    m = {
        "typ": parent["typ"], "ver": parent["ver"], "id": mandate_id, "parent": parent["id"], "principal": parent["principal"],
        "agent": child["agent"], "scope": child["scope"], "limits": child["limits"],
        "delegation": {"max_depth": parent["delegation"]["max_depth"] - 1, "attenuate": True},
        "nbf": child.get("nbf", max(parent["nbf"], now_s)), "exp": child.get("exp", parent["exp"]),
        "revocation": parent["revocation"], "ledger": parent["ledger"], "sig": list(parent["sig"]),
    }
    hop = {"by": "agent", "alg": "EdDSA", "kid": agent_key.kid, "did": parent["agent"]["did"], "iat": now_s,
           "value": sign_json(signing_payload(m, len(m["sig"])), agent_key.secret_key)}
    return {**m, "sig": [*m["sig"], hop]}


def build_tripwise(**kw: Any) -> dict:
    return issue_mandate(**kw)


def build_farescout(parent: dict) -> dict:
    d = draft()
    return delegate(parent, keys.tripwise, {
        "agent": {"did": "did:web:farescout.ai"},
        "scope": {"may": ["travel:book_flight"], "may_not": d["scope"]["may_not"], "counterparties": ["iata:*"]},
        "limits": {"ccy": "USD", "total": 60000, "per_txn": 60000, "confirm_over": 50000, "confirm_on": d["limits"]["confirm_on"]},
    })


def issue_status(by: KeyPair = keys.issuer, asof: int = T0 + 120, **over: Any) -> dict:
    s = {"id": TRIPWISE_ID, "status": "active", "spent": 0, "asof": asof, "ttl": 30, **over}
    return {"status": s, "kid": by.kid, "sig": sign_json(s, by.secret_key)}


def sign_action(action_hash: str, agent_key: KeyPair, counterparty: str) -> dict:
    return {"kid": agent_key.kid, "sig": sign(canonicalize({"counterparty": counterparty, "hash": action_hash}).encode(), agent_key.secret_key)}


def action(by: KeyPair = keys.farescout, **over: Any) -> dict:
    h = over.get("hash", ACTION_HASH)
    a = {"type": "travel:book_flight", "amount": 47800, "ccy": "USD", "counterparty": "iata:SQ", "hash": h,
         **sign_action(h, by, over.get("counterparty", "iata:SQ")), **over}
    return {k: v for k, v in a.items() if v is not None}  # action(amount=None) means "no amount"


# ---- passkeys --------------------------------------------------------------------------------------------------

RP = "issuer.example"
ORIGIN = f"https://{RP}"
PASSKEY = ec.derive_private_key(int.from_bytes(bytes((i * 3 + 7) % 256 for i in range(32)), "big"), ec.SECP256R1())
PASSKEY_KID = "p256:" + b64url(PASSKEY.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.CompressedPoint))


def p256_sign(message: bytes, *, der: bool = False, high_s: Optional[bool] = None) -> str:
    """ECDSA P-256 / SHA-256, raw r||s unless `der`. `high_s` forces the S half (True: high, False: low)."""
    r, s = decode_dss_signature(PASSKEY.sign(message, ec.ECDSA(hashes.SHA256())))
    if high_s is not None and (s > P256_N // 2) != high_s:
        s = P256_N - s
    return b64url(encode_dss_signature(r, s) if der else r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def webauthn_sign(payload: Any, *, origin: str = ORIGIN, rp: str = RP, typ: str = "webauthn.get", user_present: bool = True,
                  der: bool = False, high_s: Optional[bool] = None) -> dict:
    """What a browser's navigator.credentials.get() hands back for `payload`, signed by PASSKEY."""
    auth_data = hashlib.sha256(rp.encode()).digest() + bytes([0x05 if user_present else 0x00]) + bytes(4)
    cdj = json.dumps({"type": typ, "challenge": webauthn_challenge(payload), "origin": origin, "crossOrigin": False}, separators=(",", ":")).encode()
    value = p256_sign(auth_data + hashlib.sha256(cdj).digest(), der=der, high_s=high_s)
    return {"alg": "ES256", "value": value, "webauthn": {"authenticatorData": b64url(auth_data), "clientDataJSON": b64url(cdj)}}


def passkey_draft() -> dict:
    d = draft()
    d["principal"] = {**d["principal"], "key": PASSKEY_KID}
    return d


def passkey_mandate(issuer_base: str = ISSUER_BASE, **sign_opts: Any) -> dict:
    unsigned = build_unsigned(passkey_draft(), issuer_base=issuer_base)
    return co_sign(unsigned, webauthn_sign(signing_payload(unsigned, 0), **sign_opts))


# ---- a fake issuer for httpx.MockTransport -----------------------------------------------------------------------

class FakeIssuer:
    """Enough of an issuer for a counterparty's verifier: discovery, status, agent keys, counterparty registration,
    ledger (checks the verifier's signature and the prev chain) and confirms. Records every request it serves."""

    def __init__(self, base: str = ISSUER_BASE, now: int = NOW):
        self.base = base
        self.now = now
        self.issuer_keys = [keys.issuer]            # published in discovery
        self.status_key = keys.issuer               # signs statuses
        self.status = {"status": "active", "spent": 0}
        self.webauthn: Optional[dict] = None
        self.agents = {"did:web:agents.tripwise.com": [keys.tripwise], "did:web:farescout.ai": [keys.farescout]}
        self.counterparties: dict[str, dict] = {}   # kid → {id, public_key}
        self.records: list[dict] = []               # accepted ledger records
        self.head: Optional[str] = None             # hash of the tree's last record
        self.refuse: Optional[str] = None           # answer the next ledger post with 409 <this>
        self.confirms: dict[str, dict] = {}         # ref → {decision, action_hash, redeemed}
        self.redeems: list[dict] = []
        self.calls: list[tuple[str, str]] = []

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handle))

    def count(self, method: str, path_prefix: str) -> int:
        return sum(1 for m, p in self.calls if m == method and p.startswith(path_prefix))

    def handle(self, request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        assert url.startswith(self.base + "/"), f"request left the fake issuer: {url}"
        path, method = url[len(self.base):], request.method
        self.calls.append((method, path))
        body = json.loads(request.content) if request.content else None
        if method == "GET" and path == "/.well-known/warrant.json":
            d: dict = {"issuer": ISSUER_ID, "spec": "warrant/0.2", "endpoints": {},
                       "keys": [{"kid": k.kid, "alg": "EdDSA", "public_key": b64url(k.public_key)} for k in self.issuer_keys]}
            if self.webauthn:
                d["webauthn"] = self.webauthn
            return httpx.Response(200, json=d)
        if method == "GET" and path.startswith("/r/"):
            s = {"id": path[3:], "asof": self.now, "ttl": 30, **self.status}
            return httpx.Response(200, json={"status": s, "kid": self.status_key.kid, "sig": sign_json(s, self.status_key.secret_key)})
        if method == "GET" and path.startswith("/agents/"):
            did = path[len("/agents/"):].replace("%3A", ":")
            if did not in self.agents:
                return httpx.Response(404, json={"error": "not_found"})
            return httpx.Response(200, json={"did": did, "keys": [{"kid": k.kid, "public_key": b64url(k.public_key)} for k in self.agents[did]]})
        if method == "POST" and path == "/counterparties":
            self.counterparties[body["kid"]] = {"id": body["id"], "public_key": unb64url(body["public_key"])}
            return httpx.Response(200, json={"id": body["id"], "kid": body["kid"], "verified": False})
        if method == "POST" and path.startswith("/l/"):
            return self._ledger(path[3:], body)
        m = re.fullmatch(r"/confirm/([^/]+)(/redeem)?", path)
        if m and m.group(1) in self.confirms:
            c = self.confirms[m.group(1)]
            if method == "GET" and not m.group(2):
                return httpx.Response(200, json={"decision": c["decision"], "state": c["decision"], "action_hash": c["action_hash"]})
            if method == "POST" and m.group(2):
                cp = self.counterparties.get(body["kid"])
                if not cp or not verify_json(body["sig"], {"redeem": m.group(1)}, cp["public_key"]):
                    return httpx.Response(401, json={"error": "bad_signature", "message": "redeem not signed by a registered counterparty"})
                if c.get("redeemed"):
                    return httpx.Response(409, json={"error": "replayed", "message": "confirmation already used"})
                c["redeemed"] = True
                self.redeems.append(body)
                return httpx.Response(200, json={"ok": True})
        return httpx.Response(404, json={"error": "not_found", "message": path})

    def _ledger(self, root_id: str, rec: dict) -> httpx.Response:
        kid, _, sig = rec["sig"].get("verifier", ":").rpartition(":")
        cp = self.counterparties.get(kid)
        if not cp or cp["id"] != rec["counterparty"] or not verify_json(sig, record_body(rec), cp["public_key"]):
            return httpx.Response(401, json={"error": "bad_signature", "message": "record not signed by a registered counterparty key"})
        if self.refuse:
            error, self.refuse = self.refuse, None
            return httpx.Response(409, json={"error": error, "message": "refused"})
        if rec["prev"] != self.head:
            return httpx.Response(409, json={"error": "prev_mismatch", "message": f"expected prev {self.head if self.head else 'null'}"})
        self.records.append(rec)
        self.head = record_hash(rec)
        out = {"ref": rec["ref"], "seq": len(self.records), "hash": self.head, "issuer_sig": "x"}
        if rec["decision"] == "confirm":
            out["confirm_ref"] = rec["confirm"]["ref"]
            out["poll"] = f"{self.base}/confirm/{rec['confirm']['ref']}"
            self.confirms[rec["confirm"]["ref"]] = {"decision": "confirm", "action_hash": rec["action"]["hash"]}
        if rec["decision"] == "allow":
            self.status["spent"] += rec["action"].get("amount", 0)
        return httpx.Response(200, json=out)


def tokens(*chain: dict) -> str:
    return ",".join(encode_mandate(m) for m in chain)
