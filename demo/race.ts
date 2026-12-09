/**
 * Concurrency check: eight simultaneous $300 spends against a $1,000 total must leave at most $900 spent, and a spend
 * after revocation must be refused. Run with: npm run race
 */
import { issueRootAssertion, signJson, signAction, sha256Hex, canonicalize, b64url } from "@getwarrant/core";
import { AgentClient } from "@getwarrant/node";
import { ISSUER, keys } from "./config.ts";

const now = () => Math.floor(Date.now() / 1000);
const disco = await (await fetch(`${ISSUER}/.well-known/warrant.json`)).json();
const assertion = issueRootAssertion({ root: "demo-wallet", sub: "pw_demo_race_" + Date.now().toString(36), aud: disco.issuer, level: "high", iat: now(), exp: now() + 3600 }, keys.demoRoot);
const auth = { authorization: `Warrant-Principal ${assertion}`, "content-type": "application/json" };
const call = async (path: string, body: unknown) => { const r = await fetch(ISSUER + path, { method: "POST", headers: auth, body: JSON.stringify(body) }); const j = await r.json(); if (!r.ok) throw new Error(`${path}: ${j.error} ${j.message ?? ""}`); return j; };

const tripwise = new AgentClient(keys.tripwise, ISSUER, { operator: "Tripwise Inc." });
await tripwise.register();
const req = await tripwise.requestMandate({ purpose: "race test", scope: { may: ["travel:book_hotel"], counterparties: ["api:booking.com"] }, limits: { ccy: "USD", total: 100000, per_txn: 60000, confirm_over: 60000 }, delegation: { max_depth: 0, attenuate: true }, nbf: now(), exp: now() + 3600 });
const prep = await call(`/requests/${req.request_id}/prepare`, { key: keys.principal.kid });
await call(`/requests/${req.request_id}/approve`, { sig: signJson(JSON.parse(prep.payload_to_sign), keys.principal.secretKey) });
const got = (await tripwise.awaitMandate(req.request_id, { timeoutMs: 10000 }))!;

// The hotel signs its calls to the hosted verifier with its registered key.
await fetch(`${ISSUER}/counterparties`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id: "api:booking.com", kid: keys.hotel.kid, public_key: b64url(keys.hotel.publicKey) }) });
const spend = async (i: number, signed = true, amount = 30000) => {
  const hash = sha256Hex(canonicalize({ hotel: "H" + i, amount, n: i }));
  const at = now();
  const auth = signed ? { kid: keys.hotel.kid, at, sig: signJson({ verify: hash, counterparty: "api:booking.com", at }, keys.hotel.secretKey) } : undefined;
  const r = await fetch(`${ISSUER}/verify`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ chain: [got.token], counterparty: "api:booking.com", auth, action: { type: "travel:book_hotel", amount, ccy: "USD", counterparty: "api:booking.com", hash, ...signAction(hash, keys.tripwise, "api:booking.com") } }) });
  const j = await r.json();
  return r.ok ? `${j.verdict.decision}${j.verdict.reason ? ":" + j.verdict.reason : ""}` : `http ${r.status} ${j.error}`;
};

const results = await Promise.all(Array.from({ length: 8 }, (_, i) => spend(i)));
const status = (await (await fetch(`${ISSUER}/r/${got.mandate.id}`)).json()).status;
const allowed = results.filter((r) => r === "allow").length;
console.log("8 simultaneous $300 spends against a $1,000 total:", JSON.stringify(results));
console.log(`allowed ${allowed} · spent $${status.spent / 100} of $1000 · ${status.spent <= 100000 && status.spent === allowed * 30000 ? "cap held" : "CAP EXCEEDED OR MISCOUNTED"}`);

const replay = [await spend(200, true, 1000), await spend(200, true, 1000)];
console.log("a $10 action, then the same signed action sent again:", JSON.stringify(replay));
const unsigned = await spend(50, false);
console.log("a call not signed by the hotel:", unsigned);
if (replay[0] !== "allow" || replay[1] !== "deny:replayed" || !unsigned.includes("counterparty_required")) process.exit(1);

await tripwise.revoke(got.mandate.id, "race test done");
const after = await spend(99);
console.log("after revocation:", after);
if (status.spent > 100000 || status.spent !== allowed * 30000 || after === "allow") process.exit(1);
