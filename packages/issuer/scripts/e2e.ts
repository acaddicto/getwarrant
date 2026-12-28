/**
 * End-to-end walk of the hosted issuer with the Tripwise scenario.
 *
 *   WARRANT_BASE=https://<ref>.supabase.co/functions/v1/warrant npx tsx scripts/e2e.ts
 *
 * Needs a "demo-wallet" root seeded with the public key derived from DEMO_ROOT_SEED (see README).
 */
import {
  buildRecord, canonicalize, decodeMandate, parseRootAssertion, delegate, keyPairFromSecret, issueRootAssertion, signAction, signJson, signRecordAsVerifier,
  verifyAction, verifyJson, unb64url, b64url, sha256Hex, recordHash, type Mandate, type SignedStatus, type Action,
} from "../../core/src/index.ts";

const BASE = (process.env.WARRANT_BASE ?? "").replace(/\/$/, "");
if (!BASE) throw new Error("set WARRANT_BASE");
const seed = (n: number) => new Uint8Array(32).map((_, i) => (i * 11 + n * 29) % 256);
export const DEMO_ROOT_SEED = seed(100);

const root = keyPairFromSecret("demo-wallet:signer-1", DEMO_ROOT_SEED);
const principal = keyPairFromSecret("", seed(1));
principal.kid = "key:" + b64url(principal.publicKey);
const tripwise = keyPairFromSecret("did:web:agents.tripwise.com#k1", seed(4));
const farescout = keyPairFromSecret("did:web:farescout.ai#k1", seed(5));
const airline = keyPairFromSecret("did:web:singaporeair.com#verifier", seed(7));
const hotel = keyPairFromSecret("api:booking.com#demo", seed(8));

let step = 0;
const log = (m: string) => console.log(`${String(++step).padStart(2)}. ${m}`);
const assert = (c: unknown, m: string) => { if (!c) throw new Error("ASSERT " + m); };
async function api(method: string, path: string, body?: unknown, auth?: string, extra: Record<string, string> = {}) {
  const res = await fetch(BASE + path, { method, headers: { "content-type": "application/json", ...(auth ? { authorization: auth } : {}), ...extra }, body: body === undefined ? undefined : JSON.stringify(body) });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(`${method} ${path} → ${res.status} ${JSON.stringify(j)}`);
  return j;
}

const now = () => Math.floor(Date.now() / 1000);
const disco = await api("GET", "/.well-known/warrant.json");
log(`issuer ${disco.issuer}, key ${disco.keys[0].kid}, ${disco.spec}`);
assert((await api("GET", "/health")).ok === true, "health check answers");
const issuerPk = unb64url(disco.keys[0].public_key);
const roots = await api("GET", "/roots");
assert(roots.roots.some((r: any) => r.id === "demo-wallet" && r.public_key === b64url(root.publicKey)), "demo-wallet root seeded with the expected key");

// Agents register their keys (stand-in for DID resolution).
for (const k of [tripwise, farescout]) await api("POST", "/agents", { did: k.kid.split("#")[0], kid: k.kid, public_key: b64url(k.publicKey), operator: k === tripwise ? "Tripwise Inc." : "FareScout" });
log("agent keys registered");
// Counterparties register the keys they sign ledger records with.
await api("POST", "/counterparties", { id: "iata:SQ", kid: airline.kid, public_key: b64url(airline.publicKey) });
await api("POST", "/counterparties", { id: "api:booking.com", kid: hotel.kid, public_key: b64url(hotel.publicKey) });
const impostor = keyPairFromSecret("did:web:evil.example#k", seed(66));
await api("POST", "/counterparties", { id: "iata:SQ", kid: impostor.kid, public_key: b64url(impostor.publicKey) }).then(() => assert(false, "second key for iata:SQ accepted"), (e) => assert(/id_taken/.test(String(e)), "a taken counterparty name is refused"));
log("counterparty keys registered; a second claim on iata:SQ refused");
const usageAs = (k: typeof airline, id: string, signedId = id) => { const at = now(); return api("POST", "/counterparties/usage", { id, kid: k.kid, at, sig: signJson({ usage: signedId, at }, k.secretKey) }); };
const month = new Date().toISOString().slice(0, 7);
const used = async (k: typeof airline, id: string) => (await usageAs(k, id)).months.find((m: any) => m.month === month) ?? { verified_actions: 0, allowed: 0, confirmed: 0, denied: 0, hosted: 0, dry_runs: 0 };
const usage0 = { sq: await used(airline, "iata:SQ"), bk: await used(hotel, "api:booking.com") };

// Tripwise asks for a mandate.
const draft = {
  purpose: "Book your Singapore trip, 14–18 Nov",
  scope: { may: ["travel:search", "travel:book_flight", "travel:book_hotel", "travel:cancel_own_booking"], may_not: ["payments:change_method", "travel:book_for_others", "identity:share_documents"], counterparties: ["iata:*", "api:booking.com", "api:expedia.com"] },
  limits: { ccy: "USD", total: 150000, per_txn: 60000, confirm_over: 50000, confirm_on: ["travel:cancel_own_booking"] },
  delegation: { max_depth: 2, attenuate: true },
  nbf: now(), exp: now() + 7 * 86400,
};
const agentRef = { did: "did:web:agents.tripwise.com", kid: tripwise.kid, runtime: "attest:2026.11.1" };
const reqRes = await api("POST", "/requests", { agent: agentRef, draft, sig: signJson({ agent: agentRef, draft }, tripwise.secretKey) });
log(`request ${reqRes.request_id} → consent ${reqRes.consent_url}`);
const shown = await api("GET", `/requests/${reqRes.request_id}`);
assert(shown.agent.operator === "Tripwise Inc.", "consent screen sees the operator");

// Principal: root assertion is the login; lowers per_txn to $550 and approves.
const assertion = issueRootAssertion({ root: "demo-wallet", sub: "pw_e2e_" + Date.now().toString(36), aud: disco.issuer, level: "high", iat: now(), exp: now() + 86400 }, root);
const AUTH = `Warrant-Principal ${assertion}`;
const prep = await api("POST", `/requests/${reqRes.request_id}/prepare`, { key: principal.kid, limits: { per_txn: 55000 } }, AUTH);
assert(prep.unsigned.limits.per_txn === 55000 && prep.unsigned.limits.total === 150000, "principal narrowed per_txn only");
const approved = await api("POST", `/requests/${reqRes.request_id}/approve`, { sig: signJson(JSON.parse(prep.payload_to_sign), principal.secretKey) }, AUTH);
const mandate: Mandate = decodeMandate(approved.token);
log(`mandate ${mandate.id} issued · sig by ${mandate.sig.map((s) => s.by).join(", ")}`);
assert(verifyJson(mandate.sig[1].value, { ...mandate, sig: [mandate.sig[0]] }, issuerPk), "issuer co-signature verifies against the published key");
// The assertion inside the mandate is good for as long as the mandate is, not for the length of a sign-in.
const carried = parseRootAssertion(mandate.principal.assertion)!;
assert(verifyJson(carried.signature, carried.assertion, root.publicKey) && carried.assertion.exp >= mandate.exp, `assertion outlives the mandate (${carried.assertion.exp} vs ${mandate.exp})`);

// Sessions: a sign-in gives a session that can be ended, here and everywhere.
const who = "e2e " + Date.now().toString(36);
const s1 = await api("POST", "/dev/assertion", { sub: who }), s2 = await api("POST", "/dev/assertion", { sub: who });
assert(s1.session.startsWith("wps_") && (await api("GET", "/me", undefined, `Warrant-Principal ${s1.session}`)).display === who, "a session signs the principal in");
await api("POST", "/session/end", {}, `Warrant-Principal ${s1.session}`);
await api("GET", "/me", undefined, `Warrant-Principal ${s1.session}`).then(() => assert(false, "ended session still works"), (e) => assert(/→ 401/.test(String(e)), "ended session refused"));
assert((await api("GET", "/me", undefined, `Warrant-Principal ${s2.session}`)).root === "demo-wallet", "the other session is untouched");
const s3 = await api("POST", "/dev/assertion", { sub: who });
assert((await api("POST", "/session/end", { everywhere: true }, `Warrant-Principal ${s3.session}`)).ended === 2, "sign out everywhere ends every session");
await api("GET", "/me", undefined, `Warrant-Principal ${s2.session}`).then(() => assert(false, "session survived sign-out everywhere"), (e) => assert(/→ 401/.test(String(e)), "all sessions ended"));
await api("GET", "/me", undefined, "Warrant-Principal wps_" + "A".repeat(43)).then(() => assert(false, "made-up session accepted"), (e) => assert(/→ 401/.test(String(e)), "made-up session refused"));
// Provider sign-in: nothing is accepted for a provider this issuer does not have, or without a sign-in started here.
await api("POST", "/auth/oidc/start", { root: "demo-wallet" }).then(() => assert(false, "demo wallet offered as a provider"), (e) => assert(/→ 404/.test(String(e)), "no such provider"));
await api("POST", "/auth/oidc", { root: "nope", id_token: "a.b.c" }).then(() => assert(false, "token accepted for an unknown provider"), (e) => assert(/→ 404/.test(String(e)), "unknown provider refused"));
log("sessions start, end and end everywhere · made-up sessions and unknown providers refused");
await api("GET", `/requests/${reqRes.request_id}/token`).then(() => assert(false, "unsigned poll accepted"), (e) => assert(/agent_required/.test(String(e)), "unsigned token poll refused"));
const pollAs = (k: typeof tripwise) => { const at = now(); return { "warrant-agent": `${k.kid}:${at}:${signJson({ poll: reqRes.request_id, at }, k.secretKey)}` }; };
await api("GET", `/requests/${reqRes.request_id}/token`, undefined, undefined, pollAs(farescout)).then(() => assert(false, "another agent collected the token"), (e) => assert(/forbidden/.test(String(e)), "another agent cannot collect the token"));
const polled = await api("GET", `/requests/${reqRes.request_id}/token`, undefined, undefined, pollAs(tripwise));
assert(polled.token === approved.token, "agent can collect the token by polling");

// Tripwise delegates flight booking to FareScout and registers the sub-mandate.
const sub = delegate(mandate, { agentKey: tripwise, child: { agent: { did: "did:web:farescout.ai" }, scope: { may: ["travel:book_flight"], may_not: mandate.scope.may_not, counterparties: ["iata:*"] }, limits: { ccy: "USD", total: 55000, per_txn: 55000, confirm_over: 50000, confirm_on: mandate.limits.confirm_on } } });
const { encodeMandate } = await import("../../core/src/index.ts");
const subRes = await api("POST", "/mandates", { token: encodeMandate(sub) });
log(`sub-mandate ${sub.id} registered at hop ${subRes.hop}`);
// A widened sub-mandate is refused by the issuer too.
const wide = { ...sub, limits: { ...sub.limits, per_txn: 60000, total: 60000 } };
await api("POST", "/mandates", { token: encodeMandate(wide) }).then(() => assert(false, "widened sub-mandate must be refused"), (e) => assert(/widened|bad_signature/.test(String(e)), "widened sub-mandate refused: " + e.message.slice(0, 80)));

// Counterparty side: airline verifies FareScout's $478 booking.
const keys = (kid: string) => ({ [principal.kid]: principal.publicKey, [disco.keys[0].kid]: issuerPk, [tripwise.kid]: tripwise.publicKey, [farescout.kid]: farescout.publicKey, [airline.kid]: airline.publicKey, [hotel.kid]: hotel.publicKey })[kid];
const ctx = { now: now(), keys, trustedRoots: { "demo-wallet": { publicKey: root.publicKey } }, issuerId: disco.issuer };
const status1: SignedStatus = await api("GET", `/r/${sub.id}`);
assert(status1.status.id === mandate.id && status1.status.status === "active", "status keyed by tree root, active");
const flightHash = sha256Hex(canonicalize({ flight: "SQ529", date: "2026-11-14", fare: 47800 }));
const flight: Action = { type: "travel:book_flight", amount: 47800, ccy: "USD", counterparty: "iata:SQ", hash: flightHash, ...signAction(flightHash, farescout, "iata:SQ") };
const v1 = verifyAction({ chain: [mandate, sub], action: flight, status: status1 }, { ...ctx, now: now() });
assert(v1.decision === "allow", "flight allowed: " + JSON.stringify(v1.checks.at(-1)));
const r1 = signRecordAsVerifier(buildRecord({ verdict: v1, chain: [mandate, sub], action: flight, status: status1, counterparty: "iata:SQ", prev: null }), airline);
const l1 = await api("POST", `/l/${mandate.id}`, r1);
log(`ledger seq ${l1.seq} · allow · issuer countersigned`);
// The counterparty (or anyone who saw the signed action) cannot have it recorded a second time.
const again = signRecordAsVerifier({ ...buildRecord({ verdict: v1, chain: [mandate, sub], action: flight, status: status1, counterparty: "iata:SQ", prev: l1.hash }) }, airline);
await api("POST", `/l/${mandate.id}`, again).then(() => assert(false, "replayed action recorded"), (e) => assert(/replayed/.test(String(e)), "replay refused: " + e));
// A record signed by a key that is not the counterparty's is refused.
const forged = signRecordAsVerifier(buildRecord({ verdict: { ...v1, decision: "deny", reason: "out_of_scope" }, chain: [mandate, sub], action: flight, status: status1, counterparty: "iata:SQ", prev: l1.hash }), impostor);
await api("POST", `/l/${mandate.id}`, forged).then(() => assert(false, "impostor record accepted"), (e) => assert(/counterparty_unknown/.test(String(e)), "impostor refused: " + e));
// The refused repeat is on the ledger for the principal to see, signed by the issuer, and is written once.
await api("POST", `/l/${mandate.id}`, again).catch(() => {});
const seen = (await api("GET", `/mandates/${mandate.id}/ledger`, undefined, AUTH)).records;
const traces = seen.filter((r: any) => r.decision === "deny" && r.reason === "replayed" && r.record.kind === "refused");
assert(traces.length === 1 && traces[0].record.action.hash === flightHash, "one refusal record for the repeated action, got " + traces.length);
const { sig: traceSig, ...traceBody } = traces[0].record;
assert(verifyJson(traceSig.issuer.slice(traceSig.issuer.lastIndexOf(":") + 1), traceBody, issuerPk), "refusal record is signed by the issuer");
const head = seen[0].hash;
log("replayed action refused and the attempt recorded once · record from an unregistered key refused");
const status2: SignedStatus = await api("GET", `/r/${mandate.id}`);
assert(status2.status.spent === 47800, "spent bumped to 47800, got " + status2.status.spent);

// Hotel: $540 hold trips the confirm threshold.
const hotelHash = sha256Hex(canonicalize({ hotel: "Hotel Jen Orchardgateway", nights: 4, total: 54000 }));
const hold: Action = { type: "travel:book_hotel", amount: 54000, ccy: "USD", counterparty: "api:booking.com", hash: hotelHash, ...signAction(hotelHash, tripwise, "api:booking.com") };
const v2 = verifyAction({ chain: [mandate], action: hold, status: status2 }, { ...ctx, now: now() });
assert(v2.decision === "confirm", "hotel hold needs confirm");
// prev must be the issuer-countersigned hash of record 1.
const r2 = signRecordAsVerifier(buildRecord({ verdict: v2, chain: [mandate], action: hold, status: status2, counterparty: "api:booking.com", prev: head }), hotel);
// The airline saw nothing of this action, but suppose it got hold of it: it cannot record it under its own name,
// because the agent signed it for api:booking.com.
const stolen = signRecordAsVerifier(buildRecord({ verdict: { ...v2, decision: "allow" }, chain: [mandate], action: { ...hold, type: "travel:book_flight", counterparty: "iata:SQ" }, status: status2, counterparty: "iata:SQ", prev: l1.hash }), airline);
await api("POST", `/l/${mandate.id}`, stolen).then(() => assert(false, "action recorded at a counterparty it was not signed for"), (e) => assert(/bad_signature/.test(String(e)), "wrong counterparty refused: " + e));
assert(verifyAction({ chain: [mandate], action: { ...hold, counterparty: "iata:SQ" }, status: status2 }, { ...ctx, now: now() }).reason === "bad_signature", "local verifier refuses an action signed for another counterparty");
log("an action signed for booking.com is refused at the airline, by the issuer and by a local verifier");
const l2 = await api("POST", `/l/${mandate.id}`, r2);
log(`ledger seq ${l2.seq} · confirm ${l2.confirm_ref} · polling ${l2.poll}`);
let c = await api("GET", `/confirm/${l2.confirm_ref}`);
assert(c.decision === "confirm" && c.state === "pending", "confirm pending");
// Wrong prev is rejected.
await api("POST", `/l/${mandate.id}`, { ...r2, ref: "led_" + r2.ref.slice(4, 8) + "X".repeat(22), prev: null }).then(() => assert(false, "bad prev accepted"), (e) => assert(/prev_mismatch|malformed|duplicate|bad_signature|replayed/.test(String(e)), "altered record refused"));
// Principal approves. A passkey that is not theirs cannot answer.
await api("POST", `/confirm/${l2.confirm_ref}/reply`, { reply: "allow", credential_id: "not-mine", sig: signJson({}, principal.secretKey) }, AUTH).then(() => assert(false, "foreign passkey answered"), (e) => assert(/unknown_passkey/.test(String(e)), "foreign passkey refused"));
const replyBody = { confirm: l2.confirm_ref, mandate: mandate.id, action_hash: hotelHash, amount: 54000, reply: "allow" };
await api("POST", `/confirm/${l2.confirm_ref}/reply`, { reply: "allow", sig: signJson(replyBody, principal.secretKey) }, AUTH);
c = await api("GET", `/confirm/${l2.confirm_ref}`);
assert(c.decision === "allow", "confirm resolved to allow");
// The confirmation can be used for one action only.
await api("POST", `/confirm/${l2.confirm_ref}/redeem`, { kid: hotel.kid, sig: signJson({ redeem: l2.confirm_ref }, hotel.secretKey) });
await api("POST", `/confirm/${l2.confirm_ref}/redeem`, { kid: hotel.kid, sig: signJson({ redeem: l2.confirm_ref }, hotel.secretKey) }).then(() => assert(false, "confirmation used twice"), (e) => assert(/replayed/.test(String(e)), "second use refused"));
const status3: SignedStatus = await api("GET", `/r/${mandate.id}`);
assert(status3.status.spent === 47800 + 54000, "spent includes the confirmed hold, got " + status3.status.spent);
log(`principal confirmed · spent now ${status3.status.spent}`);

// Principal views.
const list = await api("GET", "/mandates", undefined, AUTH);
assert(list.mandates.length === 2, "principal sees both hops");
const detail = await api("GET", `/mandates/${mandate.id}`, undefined, AUTH);
assert(detail.children.length === 1 && detail.ledger_count >= 3, "detail shows child and ledger");
const exp = await api("GET", `/mandates/${mandate.id}/export`, undefined, AUTH);
const { sig: exportSig, ...exportBody } = exp;
assert(verifyJson(exportSig.value, exportBody, issuerPk), "export signature verifies");
assert(exp.ledger.length >= 3 && exp.chain_head, "export carries the ledger and chain head");
log(`export: ${exp.mandates.length} mandates, ${exp.ledger.length} records, head ${String(exp.chain_head).slice(0, 12)}…`);

// Revocation push: a counterparty names an address, and only a plain public https one on its own domain will do.
const hookAs = (k: typeof airline, id: string, url: string | null, signedUrl = url) => { const at = now(); return api("POST", "/counterparties/hook", { id, kid: k.kid, url, at, sig: signJson({ hook: signedUrl, id, at }, k.secretKey) }); };
for (const [bad, why] of [["http://getwarrant.dev/x", "not https"], ["https://127.0.0.1/x", "an address literal"], ["https://getwarrant.dev:8443/x", "a port"], ["https://localhost/x", "localhost"], ["https://intranet.corp/x", "an internal name"]] as const)
  await hookAs(airline, "iata:SQ", bad).then(() => assert(false, `hook with ${why} accepted`), (e) => assert(/→ 400/.test(String(e)), `hook with ${why} refused`));
await hookAs(hotel, "api:booking.com", "https://getwarrant.dev/x").then(() => assert(false, "hook on a foreign domain accepted"), (e) => assert(/must be on booking.com/.test(String(e)), "api: hook must be on its own domain"));
await hookAs(airline, "iata:SQ", "https://getwarrant.dev/hook-test", "https://elsewhere.example/").then(() => assert(false, "unsigned hook accepted"), (e) => assert(/bad_signature/.test(String(e)), "hook must be signed"));
await hookAs(impostor, "iata:SQ", "https://getwarrant.dev/hook-test").then(() => assert(false, "impostor set a hook"), (e) => assert(/counterparty_unknown/.test(String(e)), "only the counterparty sets its hook"));
// This project's own site stands in for the airline's endpoint; it has no such page, so the push arrives and is answered 4xx.
await hookAs(airline, "iata:SQ", "https://getwarrant.dev/hook-test");
log("revocation hook: only signed, https, public and on the counterparty's own domain");

// Revoke: cascades to FareScout; verifier then denies.
const rev = await api("POST", `/mandates/${mandate.id}/revoke`, { reason: "trip cancelled" }, AUTH);
assert(rev.revoked.includes(mandate.id) && rev.revoked.includes(sub.id), "both hops revoked");
const status4: SignedStatus = await api("GET", `/r/${sub.id}`);
assert(status4.status.status === "revoked", "status reports revoked");
const v3 = verifyAction({ chain: [mandate, sub], action: flight, status: status4 }, { ...ctx, now: now() });
assert(v3.decision === "deny" && v3.reason === "revoked", "verifier denies after revocation");
const rl = await api("GET", "/revocations");
assert(rl.revoked.some((r: any) => r.id === sub.id), "revocation list carries the sub-mandate");
log(`revoked ${rev.revoked.length} mandates · verifier now returns deny · revocation list has ${rl.revoked.length} entries`);

await new Promise((r) => setTimeout(r, 4000));
if (!process.env.KEEP_HOOK) await hookAs(airline, "iata:SQ", null);
assert(recordHash(r1) === l1.hash, "issuer and verifier agree on the record hash");
const u1 = await usageAs(airline, "iata:SQ"), sq = await used(airline, "iata:SQ"), bk = await used(hotel, "api:booking.com");
assert(u1.unit === "verified_action" && u1.included_per_month >= 0 && u1.billing === "none", "usage states its unit, allowance and that nothing is billed");
assert(sq.verified_actions > usage0.sq.verified_actions && sq.allowed > usage0.sq.allowed, "the airline's verified actions were counted");
assert(sq.verified_actions - usage0.sq.verified_actions === (sq.allowed - usage0.sq.allowed) + (sq.confirmed - usage0.sq.confirmed) + (sq.denied - usage0.sq.denied), "every counted action has one outcome");
await usageAs(impostor, "iata:SQ").then(() => assert(false, "impostor read usage"), (e) => assert(/counterparty_unknown/.test(String(e)), "only the counterparty reads its usage"));
await usageAs(airline, "iata:SQ", "api:booking.com").then(() => assert(false, "unsigned usage read accepted"), (e) => assert(/bad_signature/.test(String(e)), "a usage read must be signed for that name"));
log(`usage: iata:SQ +${sq.verified_actions - usage0.sq.verified_actions} verified actions this run (${sq.hosted - usage0.sq.hosted} hosted), api:booking.com +${bk.verified_actions - usage0.bk.verified_actions}; replays are not counted`);

// A person writes a mandate themselves; the agent collects it by mandate id.
const ownDraft = { purpose: "Find me flights", scope: { may: ["travel:search"], counterparties: ["iata:*"] }, limits: {}, delegation: { max_depth: 0, attenuate: true }, exp: now() + 3 * 86400 };
await api("POST", "/requests/own", { agent: { did: "did:web:nobody.invalid" }, draft: ownDraft }, AUTH).then(() => assert(false, "mandate written for an unregistered agent"), (e) => assert(/agent_unknown/.test(String(e)), "a person can only name a registered agent"));
await api("POST", "/requests/own", { agent: { did: "did:web:farescout.ai" }, draft: ownDraft }).then(() => assert(false, "unsigned-in person filed a request"), (e) => assert(/→ 401/.test(String(e)), "writing a mandate needs a sign-in"));
await api("POST", "/requests/own", { agent: { did: "did:web:farescout.ai" }, draft: { ...ownDraft, limits: { total: 5000 } } }, AUTH).then(() => assert(false, "half a spend limit accepted"), (e) => assert(/malformed/.test(String(e)), "spend limits must be complete"));
const own = await api("POST", "/requests/own", { agent: { did: "did:web:farescout.ai" }, draft: ownDraft }, AUTH);
const ownShown = await api("GET", `/requests/${own.request_id}`);
assert(ownShown.started_by_principal === true && ownShown.draft.started_by === undefined && ownShown.agent.did === "did:web:farescout.ai", "the consent page is told the person wrote it, not who they are");
const stranger = `Warrant-Principal ${issueRootAssertion({ root: "demo-wallet", sub: "pw_e2e_other_" + Date.now().toString(36), aud: disco.issuer, level: "high", iat: now(), exp: now() + 3600 }, root)}`;
await api("POST", `/requests/${own.request_id}/prepare`, { key: principal.kid }, stranger).then(() => assert(false, "someone else approved a person's own request"), (e) => assert(/wrong_principal/.test(String(e)), "only its author can approve it"));
const ownPrep = await api("POST", `/requests/${own.request_id}/prepare`, { key: principal.kid }, AUTH);
const ownOut = await api("POST", `/requests/${own.request_id}/approve`, { sig: signJson(JSON.parse(ownPrep.payload_to_sign), principal.secretKey) }, AUTH);
const collectAs = (k: typeof tripwise, id: string) => { const at = now(); return api("GET", `/mandates/${id}/token`, undefined, undefined, { "warrant-agent": `${k.kid}:${at}:${signJson({ poll: id, at }, k.secretKey)}` }); };
const collected = await collectAs(farescout, ownOut.mandate_id);
const ownMandate = decodeMandate(collected.token);
assert(collected.token === ownOut.token && ownMandate.agent.did === "did:web:farescout.ai" && ownMandate.scope.may.join() === "travel:search" && ownMandate.limits.total === undefined && ownMandate.delegation.max_depth === 0, "the named agent collects exactly what the person signed");
await collectAs(tripwise, ownOut.mandate_id).then(() => assert(false, "another agent collected it"), (e) => assert(/→ 404/.test(String(e)), "no other agent can collect it"));
await api("GET", `/mandates/${ownOut.mandate_id}/token`).then(() => assert(false, "collected without a signature"), (e) => assert(/agent_required/.test(String(e)), "collecting needs the agent's signature"));
await api("POST", `/mandates/${ownOut.mandate_id}/revoke`, { reason: "e2e" }, AUTH);
await collectAs(farescout, ownOut.mandate_id).then(() => assert(false, "revoked mandate collected"), (e) => assert(/revoked/.test(String(e)), "a revoked mandate is not handed out"));
log(`a person wrote mandate ${ownOut.mandate_id} for farescout.ai; only that agent could collect it, and not after revocation`);
console.log("\nall good");
