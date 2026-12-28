"""Local Warrant verification: the seven checks, run in this process.

A port of the TypeScript reference (`packages/core/src`: verify.ts, attenuate.ts, mandate.ts, sigverify.ts, keys.ts,
status.ts, ledger.ts) and of the Node counterparty wrapper (`packages/node/src/verifier.ts`, `issuer-client.ts`).

`verify_action` is a pure function over parsed JSON (dicts). `LocalWarrantVerifier` wraps it for a FastAPI service:
it fetches the issuer's keys and the signed status, verifies locally against roots *you* trust, signs the ledger
record with your key and posts it to the issuer.

Mandates, statuses and records are plain dicts as parsed from JSON. A key that is absent is JavaScript's `undefined`;
a key whose value is `None` is JSON `null`. The two canonicalise differently, so do not fill absent members with None.

Needs the `cryptography` package: pip install "warrant-fastapi[signing]"
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
import secrets
import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional, Union
from urllib.parse import quote, urlsplit

import httpx

from .core import WarrantError, WarrantResult, _es_number, _VerifierBase, jcs

SPEC_VERSION = "0.2"
MANDATE_TYP = "warrant/mandate"
MAX_MANDATE_LIFETIME_S = 90 * 24 * 3600
MAX_DEPTH = 4
MAX_STATUS_TTL_S = 300
CLOCK_SKEW_S = 60

_LEVEL = {"low": 0, "substantial": 1, "high": 2}


# ---- cryptography, loaded on first use ---------------------------------------------------------------------------

class _Crypto:
    _mod: Optional[dict] = None

    @classmethod
    def get(cls) -> dict:
        if cls._mod is None:
            try:
                from cryptography.exceptions import InvalidSignature
                from cryptography.hazmat.primitives import hashes, serialization
                from cryptography.hazmat.primitives.asymmetric import ec
                from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
                from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
            except ImportError as e:  # pragma: no cover - exercised only without the optional dependency
                raise ImportError('warrant_fastapi.local needs the "cryptography" package: pip install "warrant-fastapi[signing]"') from e
            cls._mod = dict(InvalidSignature=InvalidSignature, hashes=hashes, serialization=serialization, ec=ec,
                            Ed25519PrivateKey=Ed25519PrivateKey, Ed25519PublicKey=Ed25519PublicKey, encode_dss_signature=encode_dss_signature)
        return cls._mod


# ---- JavaScript value semantics ----------------------------------------------------------------------------------
# The reference is JavaScript, and its checks lean on `undefined`, truthiness and strict equality. These helpers keep
# the port honest about them instead of approximating with Python's.

class _Undefined:
    def __repr__(self) -> str:
        return "undefined"

    def __bool__(self) -> bool:
        return False


_U: Any = _Undefined()


def _g(obj: Any, key: str) -> Any:
    """obj?.key: the member, or undefined when obj is not an object or has no such member."""
    return obj[key] if isinstance(obj, dict) and key in obj else _U


def _nn(value: Any, default: Any) -> Any:
    """value ?? default"""
    return default if value is _U or value is None else value


def _is_num(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _truthy(v: Any) -> bool:
    if v is _U or v is None or v is False:
        return False
    if _is_num(v):
        return v == v and v != 0
    if isinstance(v, str):
        return v != ""
    return True


def _is_int(v: Any) -> bool:
    """Number.isInteger"""
    return (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and math.isfinite(v) and v == int(v))


def _eq(a: Any, b: Any) -> bool:
    """a === b for values parsed from JSON (two separately parsed objects or arrays are never identical)."""
    if a is _U or b is _U or a is None or b is None:
        return a is b
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if _is_num(a) and _is_num(b):
        return a == b
    if isinstance(a, str) and isinstance(b, str):
        return a == b
    return False


def _n(v: Any) -> float:
    """ToNumber for arithmetic and comparison: null is 0, booleans 0/1; anything else that is not a number is NaN,
    so every comparison with it is false."""
    if v is None:
        return 0
    if isinstance(v, bool):
        return int(v)
    return v if _is_num(v) else float("nan")


def _s(v: Any) -> str:
    """Template-literal stringification."""
    if v is _U:
        return "undefined"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        return "NaN" if v != v else ("Infinity" if v > 0 else "-Infinity") if math.isinf(v) else _es_number(v)
    if isinstance(v, str):
        return v
    if isinstance(v, (list, tuple)):
        return ",".join("" if x is None else _s(x) for x in v)
    return "[object Object]"


def _includes(xs: Any, value: Any) -> bool:
    return any(_eq(x, value) for x in xs)


# ---- canon.ts ----------------------------------------------------------------------------------------------------

def canonicalize(value: Any) -> str:
    """RFC 8785 JCS as canon.ts does it for parsed JSON: an absent member is dropped, a null (None) member is kept."""
    return jcs(value, drop_none=False)


def b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


_B64_RE = re.compile(r"[A-Za-z0-9_-]*\Z")


def unb64url(s: str) -> bytes:
    """As lenient as canon.ts: padding optional, `+` and `/` accepted, stray trailing bits ignored; anything else raises."""
    if not isinstance(s, str):
        raise ValueError("invalid base64url")
    clean = re.sub(r"=+\Z", "", s).replace("+", "-").replace("/", "_")
    if not _B64_RE.match(clean):
        raise ValueError("invalid base64url")
    if len(clean) % 4 == 1:
        clean = clean[:-1]  # a lone trailing character carries no whole byte
    return base64.urlsafe_b64decode(clean + "=" * (-len(clean) % 4))


def hash_json(value: Any) -> str:
    """SHA-256 hex over the JCS form; used for ledger chaining."""
    return hashlib.sha256(canonicalize(value).encode("utf-8")).hexdigest()


# ---- crypto.ts ---------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyPair:
    kid: str
    public_key: bytes
    secret_key: bytes  # 32-byte Ed25519 seed


def key_pair_from_seed(kid: str, seed: bytes) -> KeyPair:
    c = _Crypto.get()
    sk = c["Ed25519PrivateKey"].from_private_bytes(seed)
    pub = sk.public_key().public_bytes(c["serialization"].Encoding.Raw, c["serialization"].PublicFormat.Raw)
    return KeyPair(kid, pub, bytes(seed))


def sign(message: bytes, secret_key: bytes) -> str:
    return b64url(_Crypto.get()["Ed25519PrivateKey"].from_private_bytes(secret_key).sign(message))


def sign_json(value: Any, secret_key: bytes) -> str:
    """Ed25519 over the JCS form of a JSON value."""
    return sign(canonicalize(value).encode("utf-8"), secret_key)


def verify_ed25519(signature: Any, message: bytes, public_key: Any) -> bool:
    try:
        sig = unb64url(signature)
        if len(sig) != 64:
            return False
        _Crypto.get()["Ed25519PublicKey"].from_public_bytes(bytes(public_key)).verify(sig, message)
        return True
    except ImportError:
        raise
    except Exception:
        return False


def verify_json(signature: Any, value: Any, public_key: Any) -> bool:
    try:
        message = canonicalize(value).encode("utf-8")
    except Exception:
        return False
    return verify_ed25519(signature, message, public_key)


def der_to_raw(der: bytes) -> bytes:
    """ASN.1 DER ECDSA-Sig-Value → raw r||s (32 + 32 bytes). Same lenient reader as crypto.ts."""
    if der[0] != 0x30:
        raise ValueError("not a DER sequence")
    i = 2
    if der[1] & 0x80:
        i += der[1] & 0x7F
    out = b""
    for _ in range(2):
        if der[i] != 0x02:
            raise ValueError("expected INTEGER")
        i += 1
        length = der[i]
        i += 1
        if length & 0x80:
            n, length = length & 0x7F, 0
            for _k in range(n):
                length = (length << 8) | der[i]
                i += 1
        v = der[i:i + length]
        i += length
        while len(v) > 32 and v[0] == 0:
            v = v[1:]
        if len(v) > 32:
            raise ValueError("integer too long")
        out += v.rjust(32, b"\x00")
    return out


def verify_p256(signature: Any, message: bytes, public_key: Any) -> bool:
    """ECDSA P-256 over SHA-256(message). Accepts raw r||s (64 bytes) or DER; high-S signatures are accepted."""
    try:
        c = _Crypto.get()
        sig = unb64url(signature) if isinstance(signature, str) else bytes(signature)
        if len(sig) != 64:
            sig = der_to_raw(sig)
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
        key = c["ec"].EllipticCurvePublicKey.from_encoded_point(c["ec"].SECP256R1(), bytes(public_key))
        key.verify(c["encode_dss_signature"](r, s), message, c["ec"].ECDSA(c["hashes"].SHA256()))
        return True
    except ImportError:
        raise
    except Exception:
        return False


_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def ulid(now_ms: Optional[int] = None) -> str:
    t = int(time.time() * 1000) if now_ms is None else int(now_ms)
    head = ""
    for _ in range(10):
        head = _CROCKFORD[t % 32] + head
        t //= 32
    return head + "".join(secrets.choice(_CROCKFORD) for _ in range(16))


# ---- keys.ts -----------------------------------------------------------------------------------------------------

def public_key_from_kid(kid: Any) -> Optional[tuple[str, bytes]]:
    """Self-describing principal key ids: `key:<b64url Ed25519>` → ("EdDSA", key); `p256:<b64url compressed point>` → ("ES256", key)."""
    if not isinstance(kid, str):
        return None
    try:
        if kid.startswith("key:"):
            b = unb64url(kid[4:])
            return ("EdDSA", b) if len(b) == 32 else None
        if kid.startswith("p256:"):
            b = unb64url(kid[5:])
            return ("ES256", b) if len(b) == 33 and b[0] in (2, 3) else None
    except ValueError:
        return None
    return None


# ---- sigverify.ts ------------------------------------------------------------------------------------------------

def webauthn_challenge(payload: Any) -> str:
    """The WebAuthn challenge for a payload: base64url(SHA-256(JCS(payload)))."""
    return b64url(hashlib.sha256(canonicalize(payload).encode("utf-8")).digest())


def _reject_constant(name: str) -> Any:
    raise ValueError(f"not JSON: {name}")


def _json_parse(data: bytes) -> Any:
    """JSON.parse(new TextDecoder().decode(data)): lossy UTF-8, a leading BOM is dropped, NaN/Infinity are not JSON."""
    text = data.decode("utf-8", errors="replace")
    if text.startswith("﻿"):
        text = text[1:]
    return json.loads(text, parse_constant=_reject_constant)


def verify_signature_entry(sig: dict, payload: Any, public_key: bytes, expect: Optional[Mapping[str, Any]] = None) -> bool:
    """Verify one sig[] entry over `payload`, by its alg:
      - EdDSA: Ed25519 over JCS(payload)
      - ES256 (plain): ECDSA P-256 / SHA-256 over JCS(payload)
      - ES256 (webauthn): challenge binding + ECDSA over authenticatorData || SHA-256(clientDataJSON)
    `expect` may carry `origin` and `rp_id`; each is checked only when given.
    """
    expect = expect or {}
    alg, wa = _g(sig, "alg"), _g(sig, "webauthn")
    if alg == "EdDSA":
        return not _truthy(wa) and verify_json(_g(sig, "value"), payload, public_key)
    if alg != "ES256":
        return False
    try:
        if not _truthy(wa):
            return verify_p256(_g(sig, "value"), canonicalize(payload).encode("utf-8"), public_key)
        auth_data = unb64url(_g(wa, "authenticatorData"))
        cdj_bytes = unb64url(_g(wa, "clientDataJSON"))
        cdj = _json_parse(cdj_bytes)
        if _g(cdj, "type") != "webauthn.get":
            return False
        if not _eq(_g(cdj, "challenge"), webauthn_challenge(payload)):
            return False
        origin, rp_id = expect.get("origin"), expect.get("rp_id")
        if _truthy(origin) and not _eq(_g(cdj, "origin"), origin):
            return False
        if len(auth_data) < 37:
            return False
        if auth_data[32] & 0x01 == 0:  # user present
            return False
        if _truthy(rp_id) and hashlib.sha256(rp_id.encode("utf-8")).digest() != auth_data[:32]:
            return False
        return verify_p256(_g(sig, "value"), auth_data + hashlib.sha256(cdj_bytes).digest(), public_key)
    except ImportError:
        raise
    except Exception:
        return False


# ---- mandate.ts --------------------------------------------------------------------------------------------------

class MandateError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


_ID_RE = re.compile(r"wrt_[0-9A-HJKMNP-TV-Z]{26}\Z")


def _is_url(v: Any) -> bool:
    return isinstance(v, str) and (v.startswith("https://") or v.startswith("http://localhost"))


def validate_shape(m: Any) -> list[str]:
    """Structural rules every mandate must satisfy regardless of who signs it. Returns [] when valid."""
    errs: list[str] = []
    if not isinstance(m, dict):
        return ["mandate must be an object"]
    if _g(m, "typ") != MANDATE_TYP:
        errs.append("typ must be warrant/mandate")
    if _g(m, "ver") != SPEC_VERSION:
        errs.append(f"ver must be {SPEC_VERSION}")
    mid = _g(m, "id")
    if not isinstance(mid, str) or not _ID_RE.match(mid):
        errs.append("id must be wrt_ + 26-char ULID")
    p = _g(m, "principal")
    if not all(_truthy(_g(p, k)) for k in ("root", "sub", "key", "assertion")):
        errs.append("principal.root, sub, key and assertion are required")
    did = _g(_g(m, "agent"), "did")
    if not (isinstance(did, str) and did.startswith("did:")):
        errs.append("agent.did must be a DID")
    scope = _g(m, "scope")
    may = _g(scope, "may")
    if not isinstance(may, list) or len(may) == 0:
        errs.append("scope.may must be a non-empty list")
    cps = _g(scope, "counterparties")
    if not isinstance(cps, list) or len(cps) == 0:
        errs.append("scope.counterparties must be a non-empty list")
    L = _nn(_g(m, "limits"), {})
    for k in ("total", "per_txn", "confirm_over"):
        v = _g(L, k)
        if v is not _U and (not _is_int(v) or v < 0):
            errs.append(f"limits.{k} must be a non-negative integer")
    total, per_txn = _g(L, "total"), _g(L, "per_txn")
    if (total is not _U or per_txn is not _U) and not _truthy(_g(L, "ccy")):
        errs.append("limits.ccy is required when spend limits are set")
    if total is not _U and per_txn is not _U and _n(per_txn) > _n(total):
        errs.append("limits.per_txn cannot exceed limits.total")
    d = _g(m, "delegation")
    if _g(d, "attenuate") is not True:
        errs.append("delegation.attenuate must be true")
    depth = _g(d, "max_depth")
    if not _is_int(depth) or depth < 0 or depth > MAX_DEPTH:
        errs.append(f"delegation.max_depth must be an integer 0..{MAX_DEPTH}")
    nbf, exp = _g(m, "nbf"), _g(m, "exp")
    if not _is_int(nbf) or not _is_int(exp):
        errs.append("nbf and exp must be integer seconds")
    else:
        if exp <= nbf:
            errs.append("exp must be after nbf")
        if exp - nbf > MAX_MANDATE_LIFETIME_S:
            errs.append("mandate lifetime cannot exceed 90 days")
    if not _is_url(_g(m, "revocation")):
        errs.append("revocation must be an https URL")
    if not _is_url(_g(m, "ledger")):
        errs.append("ledger must be an https URL")
    if not isinstance(_g(m, "sig"), list):
        errs.append("sig must be an array")
    return errs


def signing_payload(m: dict, index: int) -> dict:
    """What the signature at sig[index] covers: the mandate with sig[] truncated to the entries before index."""
    return {**m, "sig": m["sig"][:index]}


KeyResolver = Callable[[str], Optional[bytes]]


def first_bad_signature(m: dict, resolve: KeyResolver, expect: Optional[Mapping[str, Any]] = None) -> int:
    """Verify every signature in sig[] in order. Returns the index of the first bad one, or -1."""
    sigs = m["sig"]
    if len(sigs) < 2:
        return 0
    if _g(sigs[0], "by") != "principal" or _g(sigs[1], "by") != "issuer":
        return 0
    for i, s in enumerate(sigs):
        if i >= 2 and _g(s, "by") != "agent":
            return i
        if i >= 1 and _g(s, "alg") != "EdDSA":  # issuer and agent hops are Ed25519
            return i
        pk = resolve(_g(s, "kid"))
        if not pk:
            return i
        if not verify_signature_entry(s, signing_payload(m, i), pk, expect if i == 0 else {}):
            return i
    return -1


def encode_mandate(m: dict) -> str:
    """Compact wire form: "wrt." + base64url(JCS JSON)."""
    return "wrt." + b64url(canonicalize(m).encode("utf-8"))


def decode_mandate(token: str) -> dict:
    if not isinstance(token, str) or not token.startswith("wrt."):
        raise MandateError("malformed", "not a warrant mandate token")
    try:
        m = _json_parse(unb64url(token[4:]))
    except Exception:
        raise MandateError("malformed", "mandate token is not valid base64url JSON") from None
    errs = validate_shape(m)
    if errs:
        raise MandateError("malformed", "; ".join(errs))
    return m


def parse_root_assertion(token: Any) -> Optional[tuple[Any, str]]:
    """Token form: base64url(JCS assertion) + "." + base64url(signature). Returns (assertion, signature) or None.
    The assertion is whatever JSON the token carries; only a dict can go on to verify."""
    if not isinstance(token, str):
        return None
    dot = token.find(".")
    if dot < 0:
        return None
    try:
        return _json_parse(unb64url(token[:dot])), token[dot + 1:]
    except Exception:
        return None


def verify_root_assertion(token: str, root_public_key: bytes) -> Optional[dict]:
    parsed = parse_root_assertion(token)
    if not parsed:
        return None
    return parsed[0] if isinstance(parsed[0], dict) and verify_json(parsed[1], parsed[0], root_public_key) else None


# ---- attenuate.ts ------------------------------------------------------------------------------------------------

def pattern_covers(parent: str, child: str) -> bool:
    """`*` covers all; `prefix:*` covers `prefix:x` and `prefix:*`; anything else must match exactly."""
    if parent == "*":
        return True
    if parent.endswith(":*"):
        return child.startswith(parent[:-1])  # keep the colon
    return _eq(parent, child)


action_matches = pattern_covers


def _min_defined(a: Any, b: Any) -> Any:
    return b if a is _U else a if b is _U else min(a, b)


def _uniq(xs: list) -> list:
    out: list = []
    for x in xs:
        if not _includes(out, x):
            out.append(x)
    return out


def _drop_undefined(d: dict) -> dict:
    return {k: v for k, v in d.items() if v is not _U}


def effective(chain: list[dict]) -> dict:
    """Intersection of a chain, hop 1 first: {"scope", "limits", "nbf", "exp"}."""
    root, rest = chain[0], chain[1:]
    eff = {
        "scope": {"may": list(root["scope"]["may"]), "may_not": list(_nn(_g(root["scope"], "may_not"), [])), "counterparties": list(root["scope"]["counterparties"])},
        "limits": {**root["limits"], "confirm_on": list(_nn(_g(root["limits"], "confirm_on"), []))},
        "nbf": root["nbf"],
        "exp": root["exp"],
    }
    for m in rest:
        es, el, ms, ml = eff["scope"], eff["limits"], m["scope"], m["limits"]
        eff = {
            "scope": {
                "may": [a for a in ms["may"] if any(action_matches(p, a) for p in es["may"])],
                "may_not": _uniq([*_nn(_g(es, "may_not"), []), *_nn(_g(ms, "may_not"), [])]),
                "counterparties": [c for c in ms["counterparties"] if any(pattern_covers(p, c) for p in es["counterparties"])],
            },
            "limits": _drop_undefined({
                "ccy": _nn(_g(el, "ccy"), _g(ml, "ccy")),
                "total": _min_defined(_g(el, "total"), _g(ml, "total")),
                "per_txn": _min_defined(_g(el, "per_txn"), _g(ml, "per_txn")),
                "confirm_over": _min_defined(_g(el, "confirm_over"), _g(ml, "confirm_over")),
                "confirm_on": _uniq([*_nn(_g(el, "confirm_on"), []), *_nn(_g(ml, "confirm_on"), [])]),
                "rate": _nn(_g(ml, "rate"), _g(el, "rate")),
            }),
            "nbf": max(eff["nbf"], m["nbf"]),
            "exp": min(eff["exp"], m["exp"]),
        }
    return eff


def check_attenuation(parent: dict, child: dict, parent_spent: int = 0) -> list[str]:
    """The attenuation table, applied to one parent/child pair. Returns [] when the child is nowhere wider than the parent."""
    v: list[str] = []
    if not _eq(_g(child, "parent"), parent["id"]):
        v.append(f"parent: child.parent={_s(_g(child, 'parent'))} does not name {parent['id']}")

    ps, cs = parent["scope"], child["scope"]
    for a in cs["may"]:
        if not any(action_matches(p, a) for p in ps["may"]):
            v.append(f"scope.may: {_s(a)} not in parent may")
    for a in _nn(_g(ps, "may_not"), []):
        if not _includes(_nn(_g(cs, "may_not"), []), a):
            v.append(f"scope.may_not: child dropped {_s(a)}")
    for c in cs["counterparties"]:
        if not any(pattern_covers(p, c) for p in ps["counterparties"]):
            v.append(f"scope.counterparties: {_s(c)} not covered by parent")

    P, C = parent["limits"], child["limits"]
    p_total, c_total = _g(P, "total"), _g(C, "total")
    p_txn, c_txn = _g(P, "per_txn"), _g(C, "per_txn")
    p_ccy, c_ccy = _g(P, "ccy"), _g(C, "ccy")
    p_over, c_over = _g(P, "confirm_over"), _g(C, "confirm_over")
    if p_total is not _U:
        remaining = max(0, p_total - parent_spent)
        if c_total is _U:
            v.append("limits.total: child must set total when parent has one")
        elif c_total > remaining:
            v.append(f"limits.total: {_s(c_total)} exceeds parent remaining {_s(remaining)}")
    if p_txn is not _U:
        if c_txn is _U:
            v.append("limits.per_txn: child must set per_txn when parent has one")
        elif c_txn > p_txn:
            v.append(f"limits.per_txn: {_s(c_txn)} > parent {_s(p_txn)}")
    if p_total is _U and (c_total is not _U or c_txn is not _U or c_ccy is not _U):
        v.append("limits: parent grants no spending authority; child cannot add any")
    if p_ccy is not _U and not _eq(c_ccy, p_ccy):
        v.append(f"limits.ccy: {_s(c_ccy)} differs from parent {_s(p_ccy)}")
    if p_over is not _U:
        if c_over is _U:
            v.append("limits.confirm_over: child must keep a threshold when parent has one")
        elif c_over > p_over:
            v.append(f"limits.confirm_over: {_s(c_over)} > parent {_s(p_over)}")
    for a in _nn(_g(P, "confirm_on"), []):
        if not _includes(_nn(_g(C, "confirm_on"), []), a):
            v.append(f"limits.confirm_on: child dropped {_s(a)}")

    pd, cd = parent["delegation"]["max_depth"], child["delegation"]["max_depth"]
    if cd != pd - 1:
        v.append(f"delegation.max_depth: must be {_s(pd - 1)}, got {_s(cd)}")
    if child["nbf"] < parent["nbf"]:
        v.append("nbf: earlier than parent")
    if child["exp"] > parent["exp"]:
        v.append("exp: later than parent")

    pp, cp = parent["principal"], child["principal"]
    if any(not _eq(_g(pp, k), _g(cp, k)) for k in ("root", "sub", "key", "assertion")):
        v.append("principal: must be identical to parent")
    if not _eq(child["revocation"], parent["revocation"]):
        v.append("revocation: must be identical to parent")
    if not _eq(child["ledger"], parent["ledger"]):
        v.append("ledger: must be identical to parent")
    return v


# ---- verify.ts ---------------------------------------------------------------------------------------------------

@dataclass
class VerifyContext:
    """Everything `verify_action` needs besides its inputs; with it, verification is a pure function."""
    now: int
    """Unix seconds."""
    keys: Union[KeyResolver, Mapping[str, bytes]]
    """Resolves issuer and agent key ids to raw Ed25519 public keys. Self-describing principal keys need no entry."""
    trusted_roots: Mapping[str, bytes]
    """Identity roots this counterparty accepts: root id → raw Ed25519 public key."""
    issuer_id: Optional[str] = None
    """The issuer identifier assertions must be scoped to (assertion `aud`). Checked when set."""
    min_level: Optional[Callable[[dict], str]] = None
    """Minimum assurance level for an action. Default: any spend needs at least "substantial"."""
    recent_action_count: Optional[int] = None
    """This tree's actions already seen in the current rate window, when the counterparty tracks one."""
    webauthn: Optional[Mapping[str, Any]] = None
    """{"origin": …, "rp_id": …} checked against a passkey-signed hop 0 when set."""
    confirmed_hash: Optional[str] = None
    """Hash of an action the principal has already confirmed; such an action is not counted against the total twice."""


def _default_min_level(action: dict) -> str:
    amount = _g(action, "amount")
    return "substantial" if amount is not _U and _n(amount) > 0 else "low"


def _same_sig(a: Any, b: Any) -> bool:
    return all(_eq(_g(a, k), _g(b, k)) for k in ("by", "alg", "kid", "value", "did", "iat"))


def parse_rate(rate: Any) -> Optional[tuple[int, int]]:
    """"20/1h" → (count, window seconds)."""
    m = re.match(r"([0-9]+)/([0-9]+)([smhd])\Z", rate) if isinstance(rate, str) else None
    if not m:
        return None
    return int(m.group(1)), int(m.group(2)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(3)]


def action_signing_input(action_hash: Any, counterparty: Any) -> bytes:
    """What the acting agent signs: JCS({counterparty, hash}). Binding the counterparty makes it good at one place only."""
    return canonicalize(_drop_undefined({"counterparty": counterparty, "hash": action_hash})).encode("utf-8")


def verify_action(chain: list[dict], action: dict, status: dict, ctx: Union[VerifyContext, Mapping[str, Any]]) -> dict:
    """The verifier decision. Pure: same inputs and context, same verdict.

    Runs the seven ordered checks; the first failure ends evaluation. `chain` is hop 1 first, the acting agent's
    mandate last; `action` is {type, amount?, ccy?, counterparty, hash, kid, sig}; `status` is the issuer's signed
    status {status: {id, status, spent, asof, ttl, reason?}, kid, sig}.

    Returns {decision, reason, checks: [{step, name, ok, detail, reason?}], mandate, root, hop, ttl} plus `effective`
    ({scope, limits, nbf, exp}) unless the decision is deny.

    Input that passes the shape rules but is still not what the protocol describes (for example a mandate with no
    `limits` at all) makes the TypeScript reference throw; here it raises MandateError("malformed").
    """
    if not isinstance(ctx, VerifyContext):
        ctx = VerifyContext(**ctx)
    try:
        return _verify_action(chain, action, status, ctx)
    except (TypeError, KeyError, IndexError, AttributeError) as e:
        raise MandateError("malformed", f"input is not a well-formed mandate chain, action or status ({type(e).__name__}: {e})") from e


def _verify_action(chain: Any, action: dict, status: Any, ctx: VerifyContext) -> dict:
    caller_keys = ctx.keys

    def keys(kid: Any) -> Optional[bytes]:
        # Self-describing principal keys (key:…, p256:…) never need a directory.
        pk = None
        if isinstance(kid, str):
            pk = caller_keys.get(kid) if isinstance(caller_keys, Mapping) else caller_keys(kid)
        if pk is None:
            parsed = public_key_from_kid(kid)
            pk = parsed[1] if parsed else None
        return pk

    checks: list[dict] = []
    is_list = isinstance(chain, list)
    root = chain[0] if is_list and chain else _U
    acting = chain[-1] if is_list and chain else _U
    base = {
        "mandate": _nn(_g(acting, "id"), ""),
        "root": _nn(_g(root, "id"), ""),
        "hop": len(chain) if is_list else 0,
        "ttl": _nn(_g(_g(status, "status"), "ttl"), 0),
    }

    def passed(step: int, name: str, detail: str) -> None:
        checks.append({"step": step, "name": name, "ok": True, "detail": detail})

    def fail(step: int, name: str, detail: str, reason: str) -> dict:
        checks.append({"step": step, "name": name, "ok": False, "detail": detail, "reason": reason})
        return {"decision": "deny", "reason": reason, "checks": checks, **base}

    # ---- 1. Signatures and chain integrity ----------------------------------------------------------------------
    S1 = "Signature chain"
    if not is_list or len(chain) == 0:
        return fail(1, S1, "empty chain", "malformed")
    for m in chain:
        errs = validate_shape(m)
        if errs:
            return fail(1, S1, f"malformed mandate {_s(_g(m, 'id'))}: {errs[0]}", "malformed")
    if "parent" in root:
        return fail(1, S1, "hop 1 must not have a parent", "bad_chain")
    if not _eq(_g(root["sig"][0] if root["sig"] else _U, "kid"), root["principal"]["key"]):
        return fail(1, S1, "principal signature kid does not match principal.key", "bad_signature")
    webauthn = ctx.webauthn or {}
    bad = first_bad_signature(root, keys, {"origin": webauthn.get("origin"), "rp_id": webauthn.get("rp_id")})
    if bad >= 0:
        by = _nn(_g(root["sig"][bad] if bad < len(root["sig"]) else _U, "by"), "missing")
        return fail(1, S1, f"hop 1 signature {bad} ({_s(by)}) does not verify", "bad_signature")
    for i in range(1, len(chain)):
        parent, child = chain[i - 1], chain[i]
        if not _eq(_g(child, "parent"), parent["id"]):
            return fail(1, S1, f"hop {i + 1} parent {_s(_g(child, 'parent'))} is not {parent['id']}", "bad_chain")
        if len(child["sig"]) != len(parent["sig"]) + 1:
            return fail(1, S1, f"hop {i + 1} must carry exactly one more signature than its parent", "bad_chain")
        for k in range(len(parent["sig"])):
            if not _same_sig(child["sig"][k], parent["sig"][k]):
                return fail(1, S1, f"hop {i + 1} signature {k} differs from parent", "bad_chain")
        hop = child["sig"][-1]
        parent_did = parent["agent"]["did"]
        hop_kid = _g(hop, "kid")
        if _g(hop, "by") != "agent" or not _eq(_g(hop, "did"), parent_did) or not hop_kid.startswith(parent_did + "#"):
            return fail(1, S1, f"hop {i + 1} must be signed by {parent_did}", "bad_signature")
        pk = keys(hop_kid)
        if not pk or not verify_json(_g(hop, "value"), signing_payload(child, len(child["sig"]) - 1), pk):
            return fail(1, S1, f"hop {i + 1} agent signature does not verify", "bad_signature")
    # The action itself must be signed by the acting agent.
    acting_did = acting["agent"]["did"]
    action_kid = action["kid"] if "kid" in action else _U
    if not action_kid.startswith(acting_did + "#"):
        return fail(1, S1, f"action signed by {action_kid}, not by {acting_did}", "bad_signature")
    acting_pk = keys(action_kid)
    counterparty = _g(action, "counterparty")
    if not acting_pk or not isinstance(counterparty, str) or not verify_ed25519(_g(action, "sig"), action_signing_input(_g(action, "hash"), counterparty), acting_pk):
        return fail(1, S1, "action signature does not verify for this action and counterparty", "bad_signature")
    passed(1, S1, " → ".join(f"hop {i + 1} {m['agent']['did']}" for i, m in enumerate(chain)))

    # ---- 2. Principal assertion ---------------------------------------------------------------------------------
    S2 = "Principal binding"
    parsed = parse_root_assertion(root["principal"]["assertion"])
    if not parsed:
        return fail(2, S2, "assertion unparseable", "principal_unverified")
    a, a_sig = parsed
    if a is None:
        raise TypeError("assertion is JSON null")  # the reference throws on this too
    a_root = _g(a, "root")
    trusted = ctx.trusted_roots.get(a_root) if isinstance(a_root, str) else None
    if not trusted:
        return fail(2, S2, f"root {_s(a_root)} not trusted by this counterparty", "principal_unverified")
    if not verify_json(a_sig, a, trusted):
        return fail(2, S2, "assertion signature does not verify", "principal_unverified")
    if not _eq(a_root, root["principal"]["root"]) or not _eq(_g(a, "sub"), root["principal"]["sub"]):
        return fail(2, S2, "assertion does not name this principal", "principal_unverified")
    if _truthy(ctx.issuer_id) and not _eq(_g(a, "aud"), ctx.issuer_id):
        return fail(2, S2, f"assertion scoped to {_s(_g(a, 'aud'))}, not {ctx.issuer_id}", "principal_unverified")
    if not _is_num(_g(a, "exp")) or not math.isfinite(_n(_g(a, "exp"))) or _g(a, "level") not in ("low", "substantial", "high"):
        return fail(2, S2, "assertion carries no expiry or no known assurance level", "principal_unverified")
    if _n(_g(a, "exp")) + CLOCK_SKEW_S < ctx.now:
        return fail(2, S2, "assertion expired", "principal_unverified")
    need = (ctx.min_level or _default_min_level)(action)
    level = _g(a, "level")
    if _LEVEL.get(level if isinstance(level, str) else "", float("nan")) < _LEVEL.get(need if isinstance(need, str) else "", float("nan")):
        return fail(2, S2, f"assurance {_s(level)} below required {_s(need)}", "principal_unverified")
    passed(2, S2, f"{_s(a_root)} · {_s(level)}")

    # ---- 3. Status and validity window --------------------------------------------------------------------------
    S3 = "Status"
    st = status["status"]
    issuer_kid = root["sig"][1]["kid"]
    status_kid = _g(status, "kid")
    # The issuer may have rotated its key since the mandate was signed: any key of the same issuer identifier that
    # the resolver still vouches for may sign the status.
    if not isinstance(status_kid, str) or status_kid.split("#")[0] != issuer_kid.split("#")[0]:
        return fail(3, S3, "status not signed by the mandate's issuer", "stale")
    issuer_pk = keys(status_kid)
    if not issuer_pk or not verify_json(_g(status, "sig"), st, issuer_pk):
        return fail(3, S3, "status signature does not verify", "stale")
    st_id, st_ttl, st_asof, st_status, st_reason, st_spent = (_g(st, k) for k in ("id", "ttl", "asof", "status", "reason", "spent"))
    if not _eq(st_id, root["id"]):
        return fail(3, S3, f"status is for {_s(st_id)}, not tree root {root['id']}", "stale")
    if _n(st_ttl) > MAX_STATUS_TTL_S:
        return fail(3, S3, f"ttl {_s(st_ttl)} exceeds {MAX_STATUS_TTL_S}", "stale")
    if ctx.now - _n(st_asof) > _n(st_ttl) + CLOCK_SKEW_S:
        return fail(3, S3, f"status is {_s(ctx.now - _n(st_asof))}s old, ttl {_s(st_ttl)}", "stale")
    why = ": " + _s(st_reason) if _truthy(st_reason) else ""
    if st_status == "revoked":
        return fail(3, S3, f"revoked{why}", "revoked")
    if st_status == "suspended":
        return fail(3, S3, f"suspended{why}", "revoked")
    if st_status == "expired":
        return fail(3, S3, "issuer reports expired", "expired")
    for i, m in enumerate(chain):
        if ctx.now < m["nbf"] - CLOCK_SKEW_S:
            return fail(3, S3, f"hop {i + 1} not valid until {_s(m['nbf'])}", "not_yet_valid")
        if ctx.now > m["exp"] + CLOCK_SKEW_S:
            return fail(3, S3, f"hop {i + 1} expired at {_s(m['exp'])}", "expired")
    passed(3, S3, f"active · asof {_s(st_asof)} · spent {_s(st_spent)}")

    # ---- 4. Attenuation -----------------------------------------------------------------------------------------
    for i in range(1, len(chain)):
        v = check_attenuation(chain[i - 1], chain[i])
        if v:
            return fail(4, "Attenuation", f"hop {i + 1}: {v[0]}", "widened")
    passed(4, "Attenuation", "single hop" if len(chain) == 1 else f"{len(chain) - 1} sub-mandate(s) narrower than parent")

    # ---- 5. Scope -----------------------------------------------------------------------------------------------
    eff = effective(chain)
    a_type = _g(action, "type")
    refused = next((p for p in _nn(_g(eff["scope"], "may_not"), []) if action_matches(p, a_type)), None)
    if refused is not None:
        return fail(5, "Scope", f"{_s(a_type)} is refused by may_not ({_s(refused)})", "out_of_scope")
    if not any(action_matches(p, a_type) for p in eff["scope"]["may"]):
        return fail(5, "Scope", f"{_s(a_type)} is not in effective may", "out_of_scope")
    if not any(pattern_covers(p, counterparty) for p in eff["scope"]["counterparties"]):
        return fail(5, "Scope", f"counterparty {counterparty} not in effective counterparties", "out_of_scope")
    passed(5, "Scope", f"{_s(a_type)} ∈ may · counterparty {counterparty}")

    # ---- 6. Limits ----------------------------------------------------------------------------------------------
    L = eff["limits"]
    amount = _g(action, "amount")
    l_total, l_txn, l_over, l_rate = _g(L, "total"), _g(L, "per_txn"), _g(L, "confirm_over"), _g(L, "rate")
    confirmed = ctx.confirmed_hash is not None and _eq(ctx.confirmed_hash, _g(action, "hash"))
    # A confirmed action's amount was added to the tree's spend when the principal replied; don't count it twice.
    spent_before: Any = _n(st_spent)
    if confirmed and amount is not _U:
        diff = _n(st_spent) - _n(amount)
        spent_before = diff if diff != diff else max(0, diff)
    if amount is not _U:
        if not _is_int(amount) or amount < 0:
            return fail(6, "Limits", "amount must be a non-negative integer in minor units", "malformed")
        if l_total is _U or l_txn is _U:
            return fail(6, "Limits", "mandate grants no spending authority", "over_limit")
        if not _eq(_g(action, "ccy"), _g(L, "ccy")):
            return fail(6, "Limits", f"currency {_s(_g(action, 'ccy'))} is not mandate currency {_s(_g(L, 'ccy'))}", "over_limit")
        if amount > l_txn:
            return fail(6, "Limits", f"{_s(amount)} > per_txn {_s(l_txn)}", "over_limit")
        if spent_before + amount > l_total:
            return fail(6, "Limits", f"spent {_s(spent_before)} + {_s(amount)} > total {_s(l_total)}", "over_limit")
    if _truthy(l_rate) and ctx.recent_action_count is not None:
        r = parse_rate(l_rate)
        if r and ctx.recent_action_count >= r[0]:
            return fail(6, "Limits", f"rate {_s(l_rate)} exhausted", "over_limit")
    passed(6, "Limits", "no amount" if amount is _U else f"{_s(amount)} ≤ per_txn {_s(l_txn)} · {_s(spent_before + amount)} ≤ total {_s(l_total)}")

    # ---- 7. Confirm threshold -----------------------------------------------------------------------------------
    S7 = "Confirm threshold"
    if confirmed:
        passed(7, S7, "already confirmed by the principal for this exact action")
        return {"decision": "allow", "reason": None, "checks": checks, "effective": eff, **base}
    over_threshold = amount is not _U and l_over is not _U and amount > l_over
    always_confirm = any(action_matches(p, a_type) for p in _nn(_g(L, "confirm_on"), []))
    if over_threshold or always_confirm:
        passed(7, S7, f"{_s(amount)} > confirm_over {_s(l_over)}" if over_threshold else f"{_s(a_type)} ∈ confirm_on")
        return {"decision": "confirm", "reason": None, "checks": checks, "effective": eff, **base}
    passed(7, S7, "under threshold")
    return {"decision": "allow", "reason": None, "checks": checks, "effective": eff, **base}


# ---- ledger.ts ---------------------------------------------------------------------------------------------------

def record_body(record: dict) -> dict:
    """The part of a record that is hashed and signed: everything except the verifier's and issuer's own signatures."""
    body = {k: v for k, v in record.items() if k != "sig"}
    body["sig"] = _drop_undefined({"agent": _g(_g(record, "sig"), "agent")})
    return body


def record_hash(record: dict) -> str:
    return hash_json(record_body(record))


def build_record(*, verdict: dict, chain: list[dict], action: dict, status: dict, counterparty: str, prev: Optional[str],
                 at_ms: Optional[int] = None, confirm_ref: Optional[str] = None) -> dict:
    """An unsigned ledger record for a verdict. `prev` is the hash of the tree's previous record, or None for the first."""
    acting = chain[-1]
    rec: dict = {
        "ref": "led_" + ulid(at_ms),
        "prev": prev,
        "mandate": {"id": acting["id"], "root": chain[0]["id"]},
        "hop": len(chain),
        "agent": acting["agent"]["did"],
        "counterparty": counterparty,
        "action": _drop_undefined({"type": _g(action, "type"), "amount": _g(action, "amount"), "ccy": _g(action, "ccy"), "hash": _g(action, "hash")}),
        "decision": verdict["decision"],
        "reason": verdict["reason"],
        "status_asof": status["status"]["asof"],
        "at": int(time.time() * 1000) if at_ms is None else at_ms,
        "sig": _drop_undefined({"agent": _g(action, "sig")}),
    }
    if verdict["decision"] == "confirm":
        rec["confirm"] = {"ref": confirm_ref if confirm_ref is not None else "cfm_" + ulid(at_ms)}
    return rec


def sign_record_as_verifier(record: dict, verifier_key: KeyPair) -> dict:
    """Adds sig.verifier = "<kid>:<Ed25519 over JCS(record_body)>"."""
    return {**record, "sig": {**record["sig"], "verifier": verifier_key.kid + ":" + sign_json(record_body(record), verifier_key.secret_key)}}


def verify_record_signature(tagged: Any, record: dict, keys: Union[KeyResolver, Mapping[str, bytes]]) -> bool:
    """Check a "<kid>:<sig>" entry of record.sig (verifier or issuer) against the record body."""
    if not isinstance(tagged, str) or ":" not in tagged:
        return False
    kid, _, sig = tagged.rpartition(":")  # kids may contain colons (DIDs); base64url never does
    pk = keys.get(kid) if isinstance(keys, Mapping) else keys(kid)
    return bool(pk) and verify_json(sig, record_body(record), pk)


# ---- the counterparty's verifier (packages/node/src/verifier.ts + issuer-client.ts) ---------------------------------

class IssuerError(Exception):
    """The issuer could not be reached, or answered something the verifier cannot use."""

    def __init__(self, what: str, status: int = 0, error: str = "", message: str = ""):
        super().__init__(f"{what} → {status} {error}: {message}" if status else what)
        self.status, self.error, self.message = status, error, message


@dataclass
class LocalCheck:
    verdict: dict
    chain: list[dict]
    ledger: Optional[dict] = None
    """What the issuer recorded: {ref, seq, hash, confirm_ref?, poll?}. None when nothing was posted."""


_REFUSALS = {
    "replayed": "this signed action, or its confirmation, has already been used",
    "over_limit": "another action was recorded first and the total would be exceeded",
    "revoked": "the mandate stopped being active a moment ago",
}
_NO_RECORD = ("malformed", "bad_chain", "bad_signature")
_CACHE_S = 300
DISCOVERY_REFETCH_MIN_S = 5
"""An unknown issuer key id triggers one early discovery refetch, but not more often than this (a mandate naming a
made-up key must not turn every request into a discovery fetch)."""


def _refused(verdict: dict, reason: str) -> dict:
    """The issuer refused to record an allow: the verdict becomes a deny, with a failed check that says why."""
    step = 3 if reason == "revoked" else 6 if reason == "over_limit" else 1
    check = {"step": step, "name": "Issuer record", "ok": False, "detail": _REFUSALS.get(reason, reason), "reason": reason}
    return {**verdict, "decision": "deny", "reason": reason, "checks": [*verdict["checks"], check]}


def _enc(s: str) -> str:
    return quote(s, safe="-_.!~*'()")  # encodeURIComponent


def _body(r: httpx.Response) -> dict:
    try:
        j = r.json()
    except Exception:
        return {}
    return j if isinstance(j, dict) else {}


class LocalWarrantVerifier(_VerifierBase):
    """One per service. Same headers and the same `require(...)` dependency as `WarrantVerifier`, but the seven checks
    run here: the issuer supplies keys and the signed status, and gets the ledger record this service signs.

        warrant = LocalWarrantVerifier("https://issuer.example", "api:booking.com", key_id="api:booking.com#k1",
                                       key_seed=SEED, trusted_roots={"eudi-wallet": EUDI_PUBLIC_KEY})

    `trusted_roots` maps each identity root this service accepts to that root's raw Ed25519 public key; a mandate whose
    principal was vouched for by any other root is denied. `min_level(action)` returns the assurance level an action
    needs ("low", "substantial" or "high"; default: any spend needs "substantial"). `now` is the clock, in Unix seconds.
    """

    def __init__(self, issuer: str, counterparty: str, *, key_id: str, key_seed: bytes, trusted_roots: Mapping[str, bytes],
                 min_level: Optional[Callable[[dict], str]] = None, client: Optional[httpx.AsyncClient] = None,
                 timeout: float = 10.0, now: Optional[Callable[[], float]] = None):
        if key_seed is None or not key_id:
            raise ValueError("key_id and key_seed are required: ledger records are signed with this service's key")
        _Crypto.get()
        super().__init__(issuer, counterparty, key_id=key_id, key_seed=key_seed, client=client, timeout=timeout)
        self._pair = key_pair_from_seed(key_id, key_seed)
        self.trusted_roots = {k: bytes(v) for k, v in trusted_roots.items()}
        self.min_level = min_level
        self._now = now or time.time
        self._disco: Optional[dict] = None
        self._disco_at = 0.0
        self._status_cache: dict[str, tuple[dict, float]] = {}
        self._agent_cache: dict[str, tuple[dict[str, bytes], float]] = {}
        self._prev_by_root: dict[str, Optional[str]] = {}

    # ---- issuer client -------------------------------------------------------------------------------------------

    async def _get(self, path: str) -> Any:
        r = await self._client.get(self.issuer + path, headers={"accept": "application/json"})
        if r.status_code >= 400:
            raise IssuerError(path, r.status_code)
        return r.json()

    async def discovery(self, *, force: bool = False) -> dict:
        """The issuer's `/.well-known/warrant.json`, cached for five minutes."""
        t = self._now()
        if force or self._disco is None or t >= self._disco_at + _CACHE_S:
            d = await self._get("/.well-known/warrant.json")
            if not isinstance(d, dict):
                raise IssuerError("discovery document is not an object")
            self._disco, self._disco_at = d, t
        return self._disco

    async def status(self, root_id: str) -> dict:
        """Signed status for a tree. Cached until five seconds before the issuer's ttl runs out."""
        hit = self._status_cache.get(root_id)
        if hit and hit[1] > self._now():
            return hit[0]
        s = await self._get(f"/r/{_enc(root_id)}")
        until = self._now() + max(0, _n(_g(_g(s, "status"), "ttl")) - 5 if _is_num(_g(_g(s, "status"), "ttl")) else 0)
        self._status_cache[root_id] = (s, until)
        sid = _g(_g(s, "status"), "id")
        if isinstance(sid, str):
            self._status_cache[sid] = (s, until)
        return s

    def forget_status(self, root_id: str) -> None:
        self._status_cache.pop(root_id, None)

    async def set_revocation_hook(self, url: Optional[str]) -> None:
        """Tell the issuer where to push revocations for this service (a public https address on its own domain), or
        None to stop. Route that address to `accept_revocation`."""
        await self.register()
        at = int(time.time())
        sig = sign_json({"hook": url, "id": self.counterparty, "at": at}, self._pair.secret_key)
        r = await self._client.post(f"{self.issuer}/counterparties/hook", json={"id": self.counterparty, "kid": self._key_id, "url": url, "at": at, "sig": sig})
        if r.status_code >= 400:
            b = _body(r)
            raise IssuerError("revocation hook", r.status_code, b.get("error", ""), b.get("message", ""))

    async def usage(self, months: int = 3) -> dict:
        """What the issuer has counted for this service, by month, newest first. The unit is a verified action: one
        ledger record the issuer accepted from it."""
        await self.register()
        at = int(time.time())
        sig = sign_json({"usage": self.counterparty, "at": at}, self._pair.secret_key)
        r = await self._client.post(f"{self.issuer}/counterparties/usage", json={"id": self.counterparty, "kid": self._key_id, "at": at, "sig": sig, "months": months})
        b = _body(r)
        if r.status_code >= 400:
            raise IssuerError("usage", r.status_code, b.get("error", ""), b.get("message", ""))
        return b

    async def usage_link(self) -> str:
        """A link that opens this service's usage in a browser. It carries a signed, read-only request after the #,
        which browsers never send to a server. The issuer accepts it for five minutes, and anyone who has the link in
        that time can read the same numbers, so treat it like a short-lived password."""
        await self.register()
        page = (await self.discovery()).get("endpoints", {}).get("usage_page")
        if not page:
            raise IssuerError("this issuer does not publish a usage page")
        at = int(time.time())
        sig = sign_json({"usage": self.counterparty, "at": at}, self._pair.secret_key)
        body = json.dumps({"id": self.counterparty, "kid": self._key_id, "at": at, "sig": sig}, separators=(",", ":"))
        return f"{page}#{b64url(body.encode())}"

    async def accept_revocation(self, body: Any) -> bool:
        """Take a revocation the issuer pushed: {typ: "warrant/revocation", issuer, root, revoked, at, sig: {kid, value}}.
        If the issuer signed it and it is recent, the cached status of that tree is dropped, so the next check asks the
        issuer and is refused. Anything else returns False and changes nothing."""
        if not isinstance(body, dict) or body.get("typ") != "warrant/revocation":
            return False
        sig, root, revoked, at = body.get("sig"), body.get("root"), body.get("revoked"), body.get("at")
        if not isinstance(sig, dict) or not isinstance(root, str) or not isinstance(revoked, list) or not _is_num(at):
            return False
        kid, value = sig.get("kid"), sig.get("value")
        disco = await self.discovery()
        issuer_id = disco.get("issuer")
        if not isinstance(kid, str) or not isinstance(issuer_id, str) or body.get("issuer") != issuer_id or not kid.startswith(issuer_id + "#"):
            return False
        if abs(time.time() - at) > 600:
            return False
        keys = _key_map(disco.get("keys"))
        if kid not in keys:
            keys = _key_map((await self.discovery(force=True)).get("keys"))
        signed = {k: v for k, v in body.items() if k != "sig"}
        if kid not in keys or not verify_json(value, signed, keys[kid]):
            return False
        for i in [root, *revoked]:
            if isinstance(i, str):
                self.forget_status(i)
        return True

    async def agent_keys(self, did: str) -> dict[str, bytes]:
        """The keys the issuer has on file for an agent DID, cached for five minutes. Unknown agents have none."""
        hit = self._agent_cache.get(did)
        if hit and hit[1] > self._now():
            return hit[0]
        try:
            entries = _g(await self._get(f"/agents/{_enc(did)}"), "keys")
        except (IssuerError, httpx.HTTPError, ValueError):
            entries = []
        keys = _key_map(entries)
        self._agent_cache[did] = (keys, self._now() + _CACHE_S)
        return keys

    async def confirm_state(self, ref: str) -> str:
        return (await self._get(f"/confirm/{_enc(ref)}"))["decision"]

    async def register(self) -> None:
        try:
            await super().register()
        except WarrantError as e:
            d = e.detail if isinstance(e.detail, dict) else {}
            raise IssuerError("counterparty registration", 502, d.get("error", ""), d.get("message", "")) from None

    async def _webauthn_expect(self, root: dict, disco: dict) -> Optional[dict]:
        """Which page a passkey-signed mandate must have been signed on. The issuer publishes the origins of its
        consent page; a signature made anywhere else is given expectations it cannot meet, so check 1 fails."""
        w = _g(root["sig"][0] if root["sig"] else _U, "webauthn")
        pub = _g(disco, "webauthn")
        if not _truthy(w) or not _truthy(pub):
            return None
        origin = ""
        try:
            origin = _s(_g(_json_parse(unb64url(_g(w, "clientDataJSON"))), "origin"))
        except Exception:
            pass  # falls through to the issuer's own origin
        host = ""
        try:
            parts = urlsplit(origin)
            host = (parts.hostname or "") if parts.scheme else ""
        except ValueError:
            pass
        origins = _nn(_g(pub, "origins"), [_g(pub, "origin")])
        ok = (isinstance(origins, list) and _includes(origins, origin)) or (_g(pub, "dev_localhost") is True and host in ("localhost", "127.0.0.1"))
        if ok:
            return {"origin": origin, "rp_id": host}
        return {"origin": _nn(_g(pub, "origin"), None), "rp_id": _nn(_g(pub, "rp_id"), None)}

    # ---- the check -----------------------------------------------------------------------------------------------

    async def check(self, chain: list[dict], action: dict, confirm_ref: Optional[str] = None) -> LocalCheck:
        """Run the seven checks for `action` under `chain` (parsed mandates, hop 1 first) and record the outcome.

        Pass `confirm_ref` when the agent is retrying an action the principal has since confirmed: if the issuer
        reports that confirm as allowed for this exact action hash, the verdict is allow, the confirmation is redeemed
        (it is good once) and no new ledger record is written. Raises IssuerError when the issuer cannot be reached.
        """
        now = int(math.floor(self._now()))
        empty = VerifyContext(now=now, keys={}, trusted_roots={})
        if not chain:
            return LocalCheck({"decision": "deny", "reason": "malformed", "checks": [], "mandate": "", "root": "", "hop": 0, "ttl": 0}, chain)
        if not isinstance(action, dict) or any(validate_shape(m) for m in chain):
            return LocalCheck(self._verify(chain, action, {}, empty), chain)  # denied at check 1; nothing to fetch
        root = chain[0]
        disco = await self.discovery()
        agent_keys: dict[str, bytes] = {}
        for did in dict.fromkeys(m["agent"]["did"] for m in chain):
            agent_keys.update(await self.agent_keys(did))

        confirmed_hash: Optional[str] = None
        if confirm_ref:
            try:
                c = await self._get(f"/confirm/{_enc(confirm_ref)}")
            except (IssuerError, httpx.HTTPError, ValueError):
                c = None
            if _g(c, "decision") == "allow" and _eq(_g(c, "action_hash"), _g(action, "hash")):
                confirmed_hash = action["hash"]
            self.forget_status(root["id"])  # the reply changed spend; use a fresh status
        status = await self.status(root["id"])

        # The issuer may have rotated its key since discovery was cached: look once more before calling a key unknown.
        issuer_keys = _key_map(_g(disco, "keys"))
        wanted = [_g(root["sig"][1] if len(root["sig"]) > 1 else _U, "kid"), _g(status, "kid")]
        if any(isinstance(k, str) and k not in issuer_keys and k not in agent_keys and not public_key_from_kid(k) for k in wanted) \
                and self._now() - self._disco_at >= DISCOVERY_REFETCH_MIN_S:
            disco = await self.discovery(force=True)
            issuer_keys = _key_map(_g(disco, "keys"))
        key_map = {**issuer_keys, **agent_keys}

        verdict = self._verify(chain, action, status, VerifyContext(
            now=now,
            keys=key_map,
            trusted_roots=self.trusted_roots,
            issuer_id=_nn(_g(disco, "issuer"), None),
            min_level=self.min_level,
            confirmed_hash=confirmed_hash,
            webauthn=await self._webauthn_expect(root, disco),
        ))

        if confirmed_hash and verdict["decision"] == "allow":
            # A confirmation is good for one action: the issuer marks it used, and refuses a second use.
            await self.register()
            r = await self._client.post(f"{self.issuer}/confirm/{_enc(confirm_ref)}/redeem",
                                        json={"kid": self._pair.kid, "sig": sign_json({"redeem": confirm_ref}, self._pair.secret_key)})
            if r.status_code >= 400:
                b = _body(r)
                if r.status_code == 409 and b.get("error") == "replayed":
                    return LocalCheck(_refused(verdict, "replayed"), chain)
                raise IssuerError("confirm redeem", r.status_code, str(b.get("error", "")), str(b.get("message", "")))
            return LocalCheck(verdict, chain, {"ref": confirm_ref, "seq": -1, "hash": "", "confirm_ref": confirm_ref})
        if verdict["reason"] in _NO_RECORD:
            return LocalCheck(verdict, chain)

        await self.register()
        # prev = hash of the last record this verifier knows for the tree; on mismatch the issuer names the real head.
        rec = build_record(verdict=verdict, chain=chain, action=action, status=status, counterparty=self.counterparty,
                           prev=self._prev_by_root.get(root["id"]))
        attempt = sign_record_as_verifier(rec, self._pair)
        # The issuer has the last word on an allow: it records under a lock on the tree, so if another counterparty's
        # action filled the total first, or the mandate was revoked a moment ago, it refuses the record: a deny.
        i = 0
        while True:
            r = await self._client.post(f"{self.issuer}/l/{_enc(root['id'])}", json=attempt)
            b = _body(r)
            if r.status_code < 400:
                posted = b
                break
            error, message = str(b.get("error", "")), str(_nn(b.get("message"), ""))
            if r.status_code == 409 and error in _REFUSALS:
                self.forget_status(root["id"])
                return LocalCheck(_refused(verdict, error), chain)
            m = re.search(r"expected prev (\S+)", message)
            if not m or i >= 3:
                raise IssuerError("ledger post", r.status_code, error, message)
            attempt = sign_record_as_verifier({**rec, "prev": None if m.group(1) == "null" else m.group(1)}, self._pair)
            i += 1
        self._prev_by_root[root["id"]] = posted.get("hash")
        if verdict["decision"] == "allow" and _truthy(_g(action, "amount")):
            self.forget_status(root["id"])  # spend changed
        ledger = {k: posted[k] for k in ("ref", "seq", "hash", "confirm_ref", "poll") if k in posted}
        return LocalCheck(verdict, chain, ledger)

    @staticmethod
    def _verify(chain: list, action: Any, status: dict, ctx: VerifyContext) -> dict:
        """verify_action, failing closed: input the reference implementation would throw on is a malformed deny."""
        try:
            return verify_action(chain, action, status, ctx)
        except MandateError as e:
            first, last = (chain[0], chain[-1]) if chain else (None, None)
            return {"decision": "deny", "reason": "malformed", "mandate": _nn(_g(last, "id"), ""), "root": _nn(_g(first, "id"), ""),
                    "hop": len(chain), "ttl": 0,
                    "checks": [{"step": 1, "name": "Signature chain", "ok": False, "detail": str(e), "reason": "malformed"}]}

    # ---- what `require` calls ------------------------------------------------------------------------------------

    async def verify(self, chain: list[str], action: dict, confirm: Optional[str] = None) -> WarrantResult:
        """Decode the `Warrant-Mandate` tokens, run `check`, and return it in the shape `require` works with."""
        try:
            mandates = [decode_mandate(t) for t in chain]
        except MandateError as e:
            raise WarrantError(400, "malformed", f"Warrant-Mandate: {e}") from None
        try:
            c = await self.check(mandates, action, confirm)
        except (IssuerError, httpx.HTTPError, ValueError) as e:
            raise WarrantError(502, "issuer_unreachable", str(e)) from None
        v = c.verdict
        return WarrantResult(v["decision"], v["reason"], v["mandate"], v["root"], v["hop"], v["checks"], c.ledger, action, v)

    async def _after_confirm(self, chain: list[str], action: dict, ref: str, result: WarrantResult) -> WarrantResult:
        # The principal allowed it while we waited: verify again as a confirmed retry, which redeems the confirmation.
        again = await self.verify(chain, action, ref)
        if again.decision != "allow":
            detail = again.checks[-1]["detail"] if again.checks else "denied"
            raise WarrantError(403, again.reason or "confirm_unresolved", detail, again.checks)
        return again


def _key_map(entries: Any) -> dict[str, bytes]:
    """[{kid, public_key}] → {kid: raw key}. Entries that are not a kid with a base64url key are skipped."""
    out: dict[str, bytes] = {}
    for k in entries if isinstance(entries, list) else []:
        kid = _g(k, "kid")
        try:
            if isinstance(kid, str):
                out[kid] = unb64url(_g(k, "public_key"))
        except ValueError:
            pass
    return out
