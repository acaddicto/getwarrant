"""Warrant for FastAPI.

The agent sends two headers:

    Warrant-Mandate: <hop-1 token>[,<sub-mandate token>...]
    Warrant-Action-Signature: <kid>:<base64url Ed25519 signature over the action hash>
    Warrant-Confirm: <confirm ref>        (only when retrying an action the principal has since confirmed)

The action hash is SHA-256 over the RFC 8785 (JCS) form of the request's JSON body, unless `describe` says otherwise.
Verification itself runs at the Warrant issuer's hosted verifier (POST /verify), which also writes the ledger record.
The service proves to the issuer that it is the counterparty it names by signing each call with its own Ed25519 key
(`key_id` and `key_seed`); the key is registered with the issuer on first use.

`warrant_fastapi.local.LocalWarrantVerifier` takes the same headers and offers the same `require(...)` dependency, but
runs the seven checks in this process instead of trusting the issuer's decision.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Any, Awaitable, Callable, Optional

import httpx
from fastapi import HTTPException, Request


def _es_number(value: float) -> str:
    """ECMAScript Number::toString for a finite double, which is what RFC 8785 prescribes."""
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    _, digits_t, exp = Decimal(repr(abs(value))).as_tuple()
    digits = "".join(map(str, digits_t)).lstrip("0")
    exp += len(digits) - len(digits.rstrip("0"))
    digits = digits.rstrip("0")
    k, n = len(digits), len(digits) + exp          # value = 0.<digits> * 10**n
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits if k == 1 else digits[0] + "." + digits[1:]
    return sign + mantissa + "e" + ("+" if e >= 0 else "-") + str(abs(e))


def jcs(value: Any, *, drop_none: bool = True) -> str:
    """RFC 8785 JSON Canonicalization: keys sorted by UTF-16 code units, no whitespace, ECMAScript number formatting.

    JavaScript drops object members whose value is `undefined` and keeps `null`. Python has one `None` for both, so
    the caller chooses: `drop_none=True` (the default) reads a `None` member as `undefined` and drops it;
    `drop_none=False` reads it as JSON `null` and keeps it, which is what parsed JSON (mandates, statuses, ledger
    records) needs to hash the same as the TypeScript implementation.
    """
    if value is None or isinstance(value, bool):
        return json.dumps(value)
    if isinstance(value, int):
        if abs(value) <= 2 ** 53:
            return str(value)
        value = float(value)                       # JSON numbers are IEEE doubles; larger integers lose precision
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JCS: non-finite number")
        return _es_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join("null" if v is None else jcs(v, drop_none=drop_none) for v in value) + "]"
    if isinstance(value, dict):
        items = sorted(((k, v) for k, v in value.items() if not (drop_none and v is None)),
                       key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(v, drop_none=drop_none) for k, v in items) + "}"
    raise TypeError(f"JCS: unsupported type {type(value)}")


def action_hash(description: Any) -> str:
    """SHA-256 over the JCS form of the description. A JSON null is kept, as every other implementation keeps it."""
    return hashlib.sha256(jcs(description, drop_none=False).encode("utf-8")).hexdigest()


@dataclass
class WarrantResult:
    decision: str                 # allow | confirm | deny
    reason: Optional[str]
    mandate: str
    root: str
    hop: int
    checks: list[dict]
    ledger: Optional[dict]        # {ref, seq, hash, confirm_ref?, poll?} or None
    action: dict
    verdict: Optional[dict] = None  # the full verdict (with `effective` and `ttl`) when verified locally


class WarrantError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str, checks: Optional[list[dict]] = None, extra: Optional[dict] = None):
        detail = {"error": code, "message": message}
        if checks:
            detail["checks"] = checks
        if extra:
            detail.update(extra)
        super().__init__(status_code=status_code, detail=detail)


class _VerifierBase:
    """What the hosted and the local verifier share: the service's own key, registration, header parsing and `require`."""

    def __init__(self, issuer: str, counterparty: str, *, key_id: Optional[str] = None, key_seed: Optional[bytes] = None,
                 client: Optional[httpx.AsyncClient] = None, timeout: float = 10.0):
        """`key_seed` is the 32-byte Ed25519 private seed this service signs its calls with and `key_id` its name
        (for example "api:booking.com#k1"). Needs the `cryptography` package. An issuer in development mode accepts
        unsigned calls for a name that has no key registered; a production issuer does not."""
        self.issuer = issuer.rstrip("/")
        self.counterparty = counterparty
        self._client = client or httpx.AsyncClient(timeout=timeout)
        self._key_id = key_id
        self._key = None
        self._registered = False
        if key_seed is not None:
            if not key_id:
                raise ValueError("key_id is required with key_seed")
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            self._key = Ed25519PrivateKey.from_private_bytes(key_seed)

    @staticmethod
    def _b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    async def register(self) -> None:
        """Register this service's public key with the issuer. Idempotent; called on first use."""
        if self._key is None or self._registered:
            return
        from cryptography.hazmat.primitives import serialization
        pub = self._key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        r = await self._client.post(f"{self.issuer}/counterparties", json={"id": self.counterparty, "kid": self._key_id, "public_key": self._b64(pub)})
        if r.status_code >= 400:
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            raise WarrantError(502, body.get("error", "issuer_error"), body.get("message", "counterparty registration failed"))
        self._registered = True

    async def verify(self, chain: list[str], action: dict, confirm: Optional[str] = None) -> WarrantResult:
        raise NotImplementedError

    async def _after_confirm(self, chain: list[str], action: dict, ref: str, result: WarrantResult) -> WarrantResult:
        """Called by `require(on_confirm="wait")` once the principal has allowed a held action."""
        return result

    async def confirm_state(self, ref: str) -> str:
        r = await self._client.get(f"{self.issuer}/confirm/{ref}")
        r.raise_for_status()
        return r.json()["decision"]

    def require(
        self,
        action: str | Callable[[Request], str],
        *,
        describe: Optional[Callable[[Request, Any], Any]] = None,
        amount: Optional[Callable[[Request, Any], Optional[tuple[int, str]]]] = None,
        on_confirm: str = "hold",
    ) -> Callable[[Request], Awaitable[WarrantResult]]:
        """FastAPI dependency factory.

            verifier = WarrantVerifier("https://api.getwarrant.dev", "iata:SQ")

            @app.post("/book")
            async def book(body: Booking, w: WarrantResult = Depends(verifier.require("travel:book_flight"))):
                ...

        `describe(request, body)` returns what gets hashed (default: the JSON body). `amount(request, body)` returns
        (minor_units, ccy) or None (default: body["amount"], body["ccy"] when both present).
        """

        async def dependency(request: Request) -> WarrantResult:
            mandate_header = request.headers.get("warrant-mandate")
            sig_header = request.headers.get("warrant-action-signature")
            if not mandate_header:
                raise WarrantError(401, "mandate_required", "send Warrant-Mandate and Warrant-Action-Signature")
            if not sig_header or ":" not in sig_header:
                raise WarrantError(401, "signature_required", "send Warrant-Action-Signature: <kid>:<sig>")
            kid, _, sig = sig_header.rpartition(":")
            chain = [t for t in mandate_header.replace(" ", ",").split(",") if t]
            try:
                body = await request.json()
            except Exception:
                body = None
            desc = describe(request, body) if describe else body
            amt = amount(request, body) if amount else _default_amount(body)
            act: dict = {
                "type": action(request) if callable(action) else action,
                "counterparty": self.counterparty,
                "hash": action_hash(desc),
                "kid": kid.strip(),
                "sig": sig.strip(),
            }
            if amt:
                act["amount"], act["ccy"] = amt
            result = await self.verify(chain, act, request.headers.get("warrant-confirm"))
            if result.decision == "deny":
                detail = result.checks[-1]["detail"] if result.checks else "denied"
                raise WarrantError(403, result.reason or "deny", detail, result.checks)
            if result.decision == "confirm":
                ref = (result.ledger or {}).get("confirm_ref")
                if on_confirm == "wait" and ref:
                    import asyncio
                    for _ in range(60):
                        state = await self.confirm_state(ref)
                        if state != "confirm":
                            break
                        await asyncio.sleep(2)
                    if state != "allow":
                        raise WarrantError(403, "principal_denied", "the principal declined or did not answer", result.checks)
                    result = await self._after_confirm(chain, act, ref, result)
                else:
                    raise WarrantError(202, "confirm", f"held for the principal; once confirmed, repeat the identical request with Warrant-Confirm: {ref}", extra={"confirm_ref": ref, "poll": (result.ledger or {}).get("poll")})
            return result

        return dependency


class WarrantVerifier(_VerifierBase):
    """One per service. `issuer` is the issuer base URL; `counterparty` is how agents name you in scope.counterparties."""

    async def verify(self, chain: list[str], action: dict, confirm: Optional[str] = None) -> WarrantResult:
        payload: dict = {"chain": chain, "action": action, "counterparty": self.counterparty}
        if confirm:
            payload["confirm"] = confirm
        if self._key is not None:
            await self.register()
            at = int(time.time())
            signed = jcs({"verify": action["hash"], "counterparty": self.counterparty, "at": at}).encode("utf-8")
            payload["auth"] = {"kid": self._key_id, "at": at, "sig": self._b64(self._key.sign(signed))}
        r = await self._client.post(f"{self.issuer}/verify", json=payload)
        if r.status_code >= 400:
            body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {"error": "issuer_error", "message": r.text}
            raise WarrantError(502 if r.status_code >= 500 else 400, body.get("error", "issuer_error"), body.get("message", ""))
        j = r.json()
        v = j["verdict"]
        return WarrantResult(v["decision"], v.get("reason"), v["mandate"], v["root"], v["hop"], v.get("checks", []), j.get("ledger"), action)


def _default_amount(body: Any) -> Optional[tuple[int, str]]:
    if isinstance(body, dict) and isinstance(body.get("amount"), int) and not isinstance(body.get("amount"), bool) and isinstance(body.get("ccy"), str):
        return body["amount"], body["ccy"]
    return None
