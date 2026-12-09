// Warrant issuer v0.1 — a single Supabase Edge Function that serves the issuer API.
// Routes are relative to the function's public base, e.g. https://<ref>.supabase.co/functions/v1/warrant
//
//   GET  /.well-known/warrant.json         issuer identity, keys, endpoints
//   GET  /roots                            identity roots this issuer accepts
//   POST /agents                           register an agent signing key   { did, kid, public_key, operator? }; did:web keys are
//                                          checked against https://<host>/.well-known/warrant-agent.json and marked verified
//   GET  /agents/:did                      an agent's registered public keys (counterparties resolve kids here in v0.1)
//   POST /counterparties                   register a counterparty signing key { id, kid, public_key }; api:<host> keys are
//                                          checked against https://<host>/.well-known/warrant-counterparty.json
//   GET  /counterparties/:id               a counterparty's registered public keys (for checking ledger records)
//   POST /verify                           hosted verifier: { chain: [tokens], action, counterparty, confirm?, auth? } → verdict,
//                                          ledger ref. auth = { kid, at, sig over {verify: action.hash, counterparty, at} }
//   POST /requests                         agent asks for a mandate         { agent, draft, sig }
//   GET  /requests/:id                     consent UI loads the request
//   POST /requests/:id/prepare             principal fixes final terms → payload to sign      (principal auth)
//   POST /requests/:id/approve             principal submits signature → mandate issued       (principal auth)
//   POST /requests/:id/decline                                                                 (principal auth)
//   GET  /me                               who the assertion says you are, and your passkeys    (principal auth)
//   POST /passkeys/options                 WebAuthn creation options with a one-shot challenge  (principal auth)
//   POST /passkeys                         register a passkey { credential_id, client_data_json, public_key_spki, public_key_alg, label? } (principal auth)
//   DELETE /passkeys/:credential_id        forget a passkey; mandates it already signed stay valid   (principal auth)
//   GET  /confirmations                    confirms waiting for this principal                        (principal auth)
//   GET  /consent/:request_id              redirects to the consent page, which is hosted as a static site
//   POST /dev/assertion                    { sub } → a demo-wallet root assertion; only while the demo-wallet root is seeded
//   POST /mandates                         agent registers a sub-mandate it issued            { token }
//   GET  /mandates                         principal's mandates                                (principal auth)
//   GET  /mandates/:id                     one mandate with status and ledger summary          (principal auth)
//   GET  /mandates/:id/ledger                                                                   (principal auth)
//   GET  /mandates/:id/export              signed dispute export                               (principal auth)
//   POST /mandates/:id/revoke              { reason? }                                         (principal auth, or agent sig)
//   GET  /r/:id                            signed status for a tree (any id in the tree)
//   GET  /revocations                      signed list of ids revoked in the last 7 days
//   POST /l/:id                            verifier posts a ledger record for a tree
//   GET  /confirm/:ref                     counterparty polls a confirm
//   POST /confirm/:ref/redeem              counterparty uses up an allowed confirm, once { kid, sig over {redeem: ref} }
//   POST /confirm/:ref/reply               principal answers { reply: "allow"|"deny", sig }     (principal auth)
//
// Auth: principals authenticate with `Authorization: Warrant-Principal <root assertion token>`.
// Agents sign their requests with a registered key, including the token poll (Warrant-Agent: <kid>:<at>:<sig>).
// Counterparties sign ledger records with a registered key. Status routes are public.

import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "@supabase/supabase-js";
// "@getwarrant/core" is mapped in deno.json to packages/core/src/index.ts on GitHub, pinned to a commit.
import {
  b64url,
  canonicalize,
  checkAttenuation,
  decodeMandate,
  encodeMandate,
  hashJson,
  issueStatus,
  keyPairFromSecret,
  mandateId,
  parseRootAssertion,
  recordHash,
  recordBody,
  actionSigningInput,
  signJson,
  signRecordAsIssuer,
  signingPayload,
  ulid,
  unb64url,
  validateShape,
  verifyJson,
  verify as verifyRaw,
  verifyAction,
  buildRecord,
  signRecordAsVerifier,
  coSign,
  verifySignatureEntry,
  webauthnChallenge,
  publicKeyFromKid,
  p256FromSpki,
  keyPairFromSecret as kpFromSecret,
  issueRootAssertion,
  MAX_DEPTH,
  type Action,
  type KeyPair,
  type LedgerRecord,
  type Mandate,
  type MandateDraft,
  type RootAssertion,
  type Signature,
} from "@getwarrant/core";

// ---------- config ----------------------------------------------------------
const env = (k: string, required = true) => {
  const v = Deno.env.get(k);
  if (!v && required) throw new Error(`missing env ${k}`);
  return v ?? "";
};
// Only WARRANT_ISSUER_SECRET is mandatory (32 random bytes, base64url). The rest default to this project's own host
// until a custom domain (api.getwarrant.dev) is in front of the function.
const SUPA_HOST = new URL(env("SUPABASE_URL")).host;
const ISSUER_DID = env("WARRANT_ISSUER_DID", false) || `did:web:${SUPA_HOST}`;
const PUBLIC_BASE = (env("WARRANT_PUBLIC_BASE", false) || `https://${SUPA_HOST}/functions/v1/warrant`).replace(/\/$/, "");
const ISSUER_KEY: KeyPair = keyPairFromSecret(`${ISSUER_DID}#k1`, unb64url(env("WARRANT_ISSUER_SECRET")));
const CONSENT_BASE = env("WARRANT_CONSENT_BASE", false) || `${PUBLIC_BASE}/consent`;
// WebAuthn relying party: the host the consent page is served from.
const RP_ID = env("WARRANT_RP_ID", false) || new URL(CONSENT_BASE).hostname;
const WEBAUTHN_ORIGIN = env("WARRANT_WEBAUTHN_ORIGIN", false) || new URL(CONSENT_BASE).origin;
const WEBAUTHN_EXPECT = { origin: WEBAUTHN_ORIGIN, rpId: RP_ID };
// Extra origins allowed to host the consent page (comma-separated), e.g. https://getwarrant.dev
const ALLOWED_ORIGINS = env("WARRANT_ALLOWED_ORIGINS", false).split(",").map((s) => s.trim()).filter(Boolean);

const db = createClient(env("SUPABASE_URL"), env("SUPABASE_SERVICE_ROLE_KEY"), { db: { schema: "warrant" }, auth: { persistSession: false } });

// ---------- helpers ---------------------------------------------------------
class HttpError extends Error {
  constructor(public status: number, public code: string, message?: string) {
    super(message ?? code);
  }
}
const json = (status: number, body: unknown, extra: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", "access-control-allow-origin": "*", ...extra } });
const nowS = () => Math.floor(Date.now() / 1000);
const iso = (s: number) => new Date(s * 1000).toISOString();

async function body<T = any>(req: Request): Promise<T> {
  try {
    return (await req.json()) as T;
  } catch {
    throw new HttpError(400, "bad_json");
  }
}

function principalKeyBytes(kid: string): Uint8Array | undefined {
  return publicKeyFromKid(kid)?.publicKey;
}

/** Accepts the legacy string form (EdDSA value) or the full { alg, value, webauthn? } object. */
function asSignature(sig: unknown): Omit<Signature, "by" | "kid"> | null {
  if (typeof sig === "string") return { alg: "EdDSA", value: sig };
  if (sig && typeof sig === "object") {
    const o = sig as any;
    if ((o.alg === "EdDSA" || o.alg === "ES256") && typeof o.value === "string") {
      const out: Omit<Signature, "by" | "kid"> = { alg: o.alg, value: o.value };
      if (o.webauthn && typeof o.webauthn.authenticatorData === "string" && typeof o.webauthn.clientDataJSON === "string") out.webauthn = { authenticatorData: o.webauthn.authenticatorData, clientDataJSON: o.webauthn.clientDataJSON };
      return out;
    }
  }
  return null;
}

const randomB64 = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));

async function principalPasskeys(p: PrincipalCtx) {
  const { data } = await db.from("passkeys").select("credential_id, kid, rp_id, label, created_at, last_used_at").eq("principal_root", p.root).eq("principal_sub", p.sub).order("created_at");
  return data ?? [];
}

async function trustedRoot(rootId: string) {
  const { data } = await db.from("roots").select("*").eq("id", rootId).maybeSingle();
  return data;
}

const DEMO_ROOT_KEY = kpFromSecret("demo-wallet:signer-1", new Uint8Array(32).map((_, i) => (i * 11 + 100 * 29) % 256));
/** Development mode is "the demo-wallet root is seeded". Remove that row and every dev allowance below goes away. */
async function devMode(): Promise<boolean> {
  const root = await trustedRoot("demo-wallet");
  return !!root && root.public_key === b64url(DEMO_ROOT_KEY.publicKey);
}

/**
 * WebAuthn expectations for this request. The consent page may be hosted on this function's own origin, on an
 * origin listed in WARRANT_ALLOWED_ORIGINS, or (in development mode only) on localhost. The rp id is the page's host.
 */
async function webauthnExpect(req: Request): Promise<{ origin: string; rpId: string }> {
  const origin = req.headers.get("origin");
  if (!origin || origin === WEBAUTHN_ORIGIN) return WEBAUTHN_EXPECT;
  let u: URL;
  try { u = new URL(origin); } catch { throw new HttpError(403, "bad_origin", `origin ${origin}`); }
  const local = (u.hostname === "localhost" || u.hostname === "127.0.0.1") && (await devMode());
  if (!ALLOWED_ORIGINS.includes(origin) && !local) throw new HttpError(403, "bad_origin", `origin ${origin} may not host the consent page`);
  return { origin, rpId: u.hostname };
}

/** Fixed-window limit per client address on the endpoints anyone can call. Fails open if the counter is unavailable. */
async function rateLimit(req: Request, name: string, max: number, windowS = 60) {
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";
  const { data, error } = await db.rpc("rate_hit", { p_key: `${name}|${ip}`, p_window_s: windowS, p_max: max });
  if (!error && data === false) throw new HttpError(429, "rate_limited", `too many ${name} requests; retry in ${windowS}s`);
}

/** The host of a did:web identifier, if it is a plain public DNS name (no port, path, IP literal or internal suffix). */
function didWebHost(did: string): string | null {
  const m = /^did:web:([a-z0-9.-]+)$/i.exec(did);
  if (!m) return null;
  const host = m[1].toLowerCase();
  if (!/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/.test(host)) return null;
  if (/\.(local|localhost|internal|lan|home|corp|test|invalid|example)$/.test(host)) return null;
  return host;
}

/**
 * Domain control: the did:web host must publish the key at /.well-known/warrant-agent.json as
 * { "did": "<did>", "operator"?: "<name>", "keys": [{ "kid": "<did>#<fragment>", "public_key": "<base64url>" }] }.
 * Returns the operator name the domain publishes when the key is listed, null otherwise.
 */
async function proveAgentKey(did: string, kid: string, publicKey: string): Promise<{ host: string; operator: string | null } | null> {
  const host = didWebHost(did);
  if (!host) return null;
  const doc = await wellKnown(host, "warrant-agent.json");
  if (doc?.did !== did || !Array.isArray(doc.keys)) return null;
  if (!doc.keys.some((k: any) => k?.kid === kid && k?.public_key === publicKey)) return null;
  return { host, operator: typeof doc.operator === "string" ? doc.operator.slice(0, 80) : null };
}

async function wellKnown(host: string, file: string): Promise<any> {
  try {
    const r = await fetch(`https://${host}/.well-known/${file}`, { redirect: "error", signal: AbortSignal.timeout(4000), headers: { accept: "application/json" } });
    if (!r.ok) return null;
    const text = await r.text();
    return text.length > 65536 ? null : JSON.parse(text);
  } catch {
    return null;
  }
}

/**
 * Domain control for a counterparty named api:<host>: the host must publish the key at /.well-known/warrant-counterparty.json
 * as { "id": "api:<host>", "keys": [{ "kid": "...", "public_key": "<base64url>" }] }. Other identifier schemes
 * (iata:…) have no domain to ask and stay unverified.
 */
async function proveCounterpartyKey(id: string, kid: string, publicKey: string): Promise<string | null> {
  const host = id.startsWith("api:") ? didWebHost("did:web:" + id.slice(4)) : null;
  if (!host) return null;
  const doc = await wellKnown(host, "warrant-counterparty.json");
  if (doc?.id !== id || !Array.isArray(doc.keys)) return null;
  return doc.keys.some((k: any) => k?.kid === kid && k?.public_key === publicKey) ? host : null;
}

/** A counterparty's registered key, if `kid` belongs to `counterparty` and may be used on this issuer. */
async function counterpartyKey(counterparty: string, kid: string): Promise<Uint8Array> {
  const { data: k } = await db.from("counterparty_keys").select("counterparty, public_key, verified_at").eq("kid", kid).maybeSingle();
  if (!k || k.counterparty !== counterparty) throw new HttpError(401, "counterparty_unknown", `register ${kid} for ${counterparty} at POST /counterparties`);
  if (!k.verified_at && !(await devMode())) throw new HttpError(403, "counterparty_unverified", "publish the key at https://<host>/.well-known/warrant-counterparty.json and register again");
  return unb64url(k.public_key);
}

/** Splits "<kid>:<sig>"; kids may contain colons, base64url never does. */
function tagged(v: string): { kid: string; sig: string } {
  const i = v.lastIndexOf(":");
  return { kid: v.slice(0, i), sig: v.slice(i + 1) };
}

interface PrincipalCtx {
  root: string;
  sub: string;
  level: RootAssertion["level"];
  assertionToken: string;
}
async function requirePrincipal(req: Request): Promise<PrincipalCtx> {
  const h = req.headers.get("authorization") ?? "";
  const m = /^Warrant-Principal\s+(\S+)$/i.exec(h);
  if (!m) throw new HttpError(401, "principal_required", "Authorization: Warrant-Principal <assertion>");
  const parsed = parseRootAssertion(m[1]);
  if (!parsed) throw new HttpError(401, "principal_unverified", "assertion unparseable");
  const root = await trustedRoot(parsed.assertion.root);
  if (!root) throw new HttpError(401, "principal_unverified", `root ${parsed.assertion.root} not accepted`);
  if (!verifyJson(parsed.signature, parsed.assertion, unb64url(root.public_key))) throw new HttpError(401, "principal_unverified", "bad assertion signature");
  if (parsed.assertion.aud !== ISSUER_DID) throw new HttpError(401, "principal_unverified", `assertion audience ${parsed.assertion.aud} is not ${ISSUER_DID}`);
  if (parsed.assertion.exp < nowS()) throw new HttpError(401, "principal_unverified", "assertion expired");
  return { root: parsed.assertion.root, sub: parsed.assertion.sub, level: parsed.assertion.level, assertionToken: m[1] };
}

async function agentKey(kid: string) {
  const { data } = await db.from("agent_keys").select("*").eq("kid", kid).maybeSingle();
  return data;
}

async function loadMandate(id: string) {
  const { data } = await db.from("mandates").select("*").eq("id", id).maybeSingle();
  if (!data) throw new HttpError(404, "not_found", `mandate ${id}`);
  return data;
}

async function treeStatus(rootRow: any) {
  const expired = rootRow.status === "active" && new Date(rootRow.exp).getTime() < Date.now();
  const status = issueStatus(
    { id: rootRow.id, status: expired ? "expired" : rootRow.status, spent: Number(rootRow.spent), asof: nowS(), ttl: 30, reason: rootRow.revoke_reason ?? undefined },
    ISSUER_KEY,
  );
  return status;
}

// Countersign a verifier's record, append it to the tree's chain, bump spend, open a confirmation if needed.
async function appendRecord(rec: LedgerRecord, rootId: string) {
  const signed = signRecordAsIssuer(rec, ISSUER_KEY);
  const hash = recordHash(signed);
  const bump = rec.decision === "allow" && rec.action.amount !== undefined;
  const { data: seq, error } = await db.rpc("append_ledger", {
    p_ref: rec.ref, p_root_id: rootId, p_mandate_id: rec.mandate.id, p_prev: rec.prev, p_hash: hash,
    p_decision: rec.decision, p_reason: rec.reason, p_amount: rec.action.amount ?? null, p_counterparty: rec.counterparty,
    p_record: signed, p_at: new Date(rec.at).toISOString(), p_bump_spend: bump,
  });
  if (error) {
    if (error.message.includes("prev_mismatch")) {
      const { data: last } = await db.from("ledger").select("hash").eq("root_id", rootId).order("seq", { ascending: false }).limit(1).maybeSingle();
      throw new HttpError(409, "prev_mismatch", `expected prev ${last?.hash ?? null}`);
    }
    if (error.code === "23505") throw new HttpError(409, "duplicate_ref");
    if (error.message.includes("duplicate_action")) throw new HttpError(409, "replayed", "this signed action is already recorded for the mandate; an agent repeating an action must describe it differently");
    if (error.message.includes("over_limit")) throw new HttpError(409, "over_limit", "the tree total would be exceeded; another action was recorded first");
    if (error.message.includes("not_active")) throw new HttpError(409, "revoked", "the mandate is no longer active");
    throw new HttpError(500, "db", error.message);
  }
  if (rec.decision === "confirm") {
    const ref = rec.confirm?.ref ?? "cfm_" + ulid();
    await db.from("confirmations").insert({ ref, root_id: rootId, mandate_id: rec.mandate.id, ledger_ref: rec.ref, action_type: rec.action.type, amount: rec.action.amount ?? null, counterparty: rec.counterparty, action_hash: rec.action.hash, expires_at: new Date(Date.now() + 15 * 60_000).toISOString() });
    return { ref: rec.ref, seq, hash, issuer_sig: signed.sig.issuer, confirm_ref: ref, poll: `${PUBLIC_BASE}/confirm/${ref}` };
  }
  return { ref: rec.ref, seq, hash, issuer_sig: signed.sig.issuer };
}

async function lastHash(rootId: string): Promise<string | null> {
  const { data } = await db.from("ledger").select("hash").eq("root_id", rootId).order("seq", { ascending: false }).limit(1).maybeSingle();
  return data?.hash ?? null;
}

// ---------- routes ----------------------------------------------------------
async function route(req: Request, path: string): Promise<Response> {
  const method = req.method;
  const seg = path.split("/").filter(Boolean);

  if (method === "OPTIONS") return new Response(null, { status: 204, headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "authorization, content-type, warrant-agent", "access-control-allow-methods": "GET,POST,DELETE,OPTIONS" } });

  // --- discovery ---
  if (method === "GET" && path === "/.well-known/warrant.json") {
    return json(200, {
      issuer: ISSUER_DID,
      spec: "warrant/0.1",
      keys: [{ kid: ISSUER_KEY.kid, alg: "EdDSA", public_key: b64url(ISSUER_KEY.publicKey) }],
      endpoints: { requests: `${PUBLIC_BASE}/requests`, mandates: `${PUBLIC_BASE}/mandates`, verify: `${PUBLIC_BASE}/verify`, agents: `${PUBLIC_BASE}/agents/{did}`, status: `${PUBLIC_BASE}/r/{id}`, ledger: `${PUBLIC_BASE}/l/{id}`, revocations: `${PUBLIC_BASE}/revocations`, confirm: `${PUBLIC_BASE}/confirm/{ref}`, counterparties: `${PUBLIC_BASE}/counterparties/{id}`, consent: `${CONSENT_BASE}/{request_id}` },
      principal_auth: "Authorization: Warrant-Principal <root assertion token>",
      // origins: every page origin a principal's passkey signature may come from. dev_localhost: localhost is accepted too.
      webauthn: { rp_id: RP_ID, origin: WEBAUTHN_ORIGIN, allowed_origins: ALLOWED_ORIGINS, origins: [...new Set([WEBAUTHN_ORIGIN, ...ALLOWED_ORIGINS])], dev_localhost: await devMode(), alg: "ES256", note: "the consent page cannot be served from *.supabase.co (the relay forces text/plain); host it on an allowed origin" },
    });
  }
  if (method === "GET" && path === "/roots") {
    const { data } = await db.from("roots").select("id, kid, public_key, kind, max_level");
    return json(200, { roots: data ?? [] });
  }

  // --- consent page ---
  if (method === "GET" && seg[0] === "consent") {
    // The page is a static site (packages/issuer/web); the Supabase relay cannot serve HTML. Send browsers to where it lives.
    if (new URL(CONSENT_BASE).host !== SUPA_HOST && seg[1]) return new Response(null, { status: 302, headers: { location: `${CONSENT_BASE}/${encodeURIComponent(seg[1])}` } });
    throw new HttpError(404, "no_route", "the consent page is hosted separately; set WARRANT_CONSENT_BASE to its address");
  }

  // --- dev root (demo-wallet) ---
  if (method === "POST" && path === "/dev/assertion") {
    if (!(await devMode())) throw new HttpError(404, "no_route", "demo-wallet root is not seeded on this issuer");
    await rateLimit(req, "dev_assertion", 30);
    const demoKey = DEMO_ROOT_KEY;
    const b = await body<{ sub?: string }>(req).catch(() => ({} as any));
    const sub = (b.sub ?? "").toString().trim();
    if (!/^[a-zA-Z0-9 ._-]{2,40}$/.test(sub)) throw new HttpError(400, "malformed", "sub: 2-40 chars, letters, digits, space . _ -");
    const t = nowS();
    const assertion = issueRootAssertion({ root: "demo-wallet", sub: "pw_demo_" + sub.toLowerCase().replace(/\s+/g, "_"), aud: ISSUER_DID, level: "high", iat: t, exp: t + 3600 }, demoKey);
    return json(200, { assertion, root: "demo-wallet", level: "high", expires_in: 3600, note: "development root; replaced by a real wallet or IdP in production" });
  }

  // --- principal: who am I, passkeys ---
  if (method === "GET" && path === "/me") {
    const p = await requirePrincipal(req);
    const w = await webauthnExpect(req);
    return json(200, { root: p.root, sub: p.sub, level: p.level, issuer: ISSUER_DID, rp_id: w.rpId, passkeys: (await principalPasskeys(p)).filter((k) => k.rp_id === w.rpId) });
  }
  if (method === "POST" && path === "/passkeys/options") {
    const p = await requirePrincipal(req);
    const challenge = randomB64();
    const { error } = await db.from("challenges").insert({ challenge, purpose: "register", principal_root: p.root, principal_sub: p.sub });
    if (error) throw new HttpError(500, "db", error.message);
    const w = await webauthnExpect(req);
    const existing = (await principalPasskeys(p)).filter((k) => k.rp_id === w.rpId);
    const userId = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${p.root}|${p.sub}`))));
    return json(200, {
      publicKey: {
        challenge,
        rp: { id: w.rpId, name: "Warrant" },
        user: { id: userId, name: `${p.sub}@${p.root}`, displayName: p.sub },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
        excludeCredentials: existing.map((k) => ({ type: "public-key", id: k.credential_id })),
        timeout: 120000,
        attestation: "none",
      },
    });
  }
  if (method === "POST" && path === "/passkeys") {
    const p = await requirePrincipal(req);
    const b = await body<{ credential_id: string; client_data_json: string; public_key_spki: string; public_key_alg: number; label?: string }>(req);
    if (b.public_key_alg !== -7) throw new HttpError(400, "malformed", "only ES256 (-7) passkeys are accepted");
    let cdj: { type?: string; challenge?: string; origin?: string };
    try { cdj = JSON.parse(new TextDecoder().decode(unb64url(b.client_data_json))); } catch { throw new HttpError(400, "malformed", "client_data_json"); }
    if (cdj.type !== "webauthn.create") throw new HttpError(400, "malformed", "clientDataJSON.type must be webauthn.create");
    const w = await webauthnExpect(req);
    if (cdj.origin !== w.origin) throw new HttpError(400, "bad_origin", `origin ${cdj.origin} is not ${w.origin}`);
    const { data: ch } = await db.from("challenges").select("*").eq("challenge", cdj.challenge ?? "").eq("purpose", "register").maybeSingle();
    if (!ch || ch.principal_root !== p.root || ch.principal_sub !== p.sub) throw new HttpError(400, "bad_challenge", "unknown or foreign challenge");
    await db.from("challenges").delete().eq("challenge", ch.challenge);
    if (new Date(ch.expires_at).getTime() < Date.now()) throw new HttpError(410, "challenge_expired");
    let point: Uint8Array;
    try { point = p256FromSpki(unb64url(b.public_key_spki)); } catch { throw new HttpError(400, "malformed", "public_key_spki is not a P-256 SubjectPublicKeyInfo"); }
    const kid = "p256:" + b64url(point);
    const { error } = await db.from("passkeys").insert({ credential_id: b.credential_id, principal_root: p.root, principal_sub: p.sub, kid, public_key: b64url(point), rp_id: w.rpId, label: b.label ?? null });
    if (error) throw new HttpError(error.code === "23505" ? 409 : 500, "db", error.message);
    return json(201, { credential_id: b.credential_id, kid });
  }

  if (method === "DELETE" && seg[0] === "passkeys" && seg.length === 2) {
    const p = await requirePrincipal(req);
    const { data, error } = await db.from("passkeys").delete().eq("credential_id", decodeURIComponent(seg[1])).eq("principal_root", p.root).eq("principal_sub", p.sub).select("credential_id");
    if (error) throw new HttpError(500, "db", error.message);
    if (!data?.length) throw new HttpError(404, "not_found");
    return json(200, { removed: data[0].credential_id });
  }
  if (method === "GET" && path === "/confirmations") {
    const p = await requirePrincipal(req);
    const { data: mine } = await db.from("mandates").select("id").eq("principal_root", p.root).eq("principal_sub", p.sub);
    const ids = (mine ?? []).map((m) => m.id);
    if (!ids.length) return json(200, { confirmations: [] });
    const { data } = await db.from("confirmations").select("ref, root_id, mandate_id, action_type, amount, counterparty, created_at, expires_at").in("mandate_id", ids).eq("state", "pending").gt("expires_at", new Date().toISOString()).order("created_at", { ascending: false });
    return json(200, { confirmations: data ?? [] });
  }

  // --- agents ---
  if (method === "POST" && path === "/agents") {
    await rateLimit(req, "agents", 30);
    const b = await body<{ did: string; kid: string; public_key: string; operator?: string }>(req);
    if (!b.did?.startsWith("did:") || !b.kid?.startsWith(b.did + "#")) throw new HttpError(400, "malformed", "kid must be <did>#<fragment>");
    let pk: Uint8Array;
    try { pk = unb64url(b.public_key); } catch { throw new HttpError(400, "malformed", "public_key must be base64url"); }
    if (pk.length !== 32) throw new HttpError(400, "malformed", "public_key must be 32 raw Ed25519 bytes");
    const existing = await agentKey(b.kid);
    const proof = await proveAgentKey(b.did, b.kid, b.public_key);
    // A kid that is already registered can only be given a different key by whoever controls the domain; otherwise
    // anyone could replace an agent's key and act as it. A verified key is never downgraded by an unproved call.
    if (existing && existing.public_key !== b.public_key && !proof) throw new HttpError(409, "key_exists", `${b.kid} is registered with a different key; publish the new key at https://<host>/.well-known/warrant-agent.json to replace it`);
    if (existing?.verified_at && !proof) return json(200, { did: b.did, kid: b.kid, verified: true, verified_host: existing.verified_host });
    const operator = proof ? proof.operator ?? (typeof b.operator === "string" ? b.operator.slice(0, 80) : null) : typeof b.operator === "string" ? b.operator.slice(0, 80) : null;
    const { error } = await db.from("agent_keys").upsert({ did: b.did, kid: b.kid, public_key: b.public_key, operator, verified_at: proof ? new Date().toISOString() : null, verified_host: proof?.host ?? null });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { did: b.did, kid: b.kid, verified: !!proof, verified_host: proof?.host ?? null, ...(proof ? {} : { note: "unverified: publish this key at https://<did:web host>/.well-known/warrant-agent.json and register again" }) });
  }
  if (method === "GET" && seg[0] === "agents" && seg.length === 2) {
    const did = decodeURIComponent(seg[1]);
    const { data } = await db.from("agent_keys").select("kid, public_key, operator, verified_at, verified_host").eq("did", did);
    if (!data?.length) throw new HttpError(404, "not_found", `no keys registered for ${did}`);
    return json(200, { did, operator: data[0].operator, verified: data.every((k) => !!k.verified_at), keys: data.map((k) => ({ kid: k.kid, alg: "EdDSA", public_key: k.public_key, verified: !!k.verified_at, verified_host: k.verified_host })) }, { "cache-control": "public, max-age=300" });
  }

  // --- counterparties ---
  if (method === "POST" && path === "/counterparties") {
    await rateLimit(req, "counterparties", 30);
    const b = await body<{ id: string; kid: string; public_key: string }>(req);
    if (typeof b.id !== "string" || !/^[a-z][a-z0-9]*:[^\s]{1,120}$/.test(b.id) || b.id.includes("*")) throw new HttpError(400, "malformed", "id must be <scheme>:<name>, e.g. api:booking.com or iata:SQ");
    if (typeof b.kid !== "string" || !/^[^\s]{3,200}$/.test(b.kid)) throw new HttpError(400, "malformed", "kid");
    let pk: Uint8Array;
    try { pk = unb64url(b.public_key); } catch { throw new HttpError(400, "malformed", "public_key must be base64url"); }
    if (pk.length !== 32) throw new HttpError(400, "malformed", "public_key must be 32 raw Ed25519 bytes");
    const host = await proveCounterpartyKey(b.id, b.kid, b.public_key);
    const { data: sameKid } = await db.from("counterparty_keys").select("*").eq("kid", b.kid).maybeSingle();
    const { data: sameId } = await db.from("counterparty_keys").select("kid, public_key").eq("counterparty", b.id);
    // Without the domain's word, a name belongs to the first key registered for it and a key id keeps its key.
    if (sameKid && (sameKid.public_key !== b.public_key || sameKid.counterparty !== b.id) && !host) throw new HttpError(409, "key_exists", `${b.kid} is already registered`);
    if (!host && (sameId ?? []).some((k) => k.kid !== b.kid)) throw new HttpError(409, "id_taken", `${b.id} already has a key; only its domain can add another`);
    if (sameKid?.verified_at && !host) return json(200, { id: b.id, kid: b.kid, verified: true, verified_host: sameKid.verified_host });
    if (!host && !(await devMode())) throw new HttpError(403, "counterparty_unverified", "publish the key at https://<host>/.well-known/warrant-counterparty.json and register again");
    const { error } = await db.from("counterparty_keys").upsert({ kid: b.kid, counterparty: b.id, public_key: b.public_key, verified_at: host ? new Date().toISOString() : null, verified_host: host });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { id: b.id, kid: b.kid, verified: !!host, verified_host: host });
  }
  if (method === "GET" && seg[0] === "counterparties" && seg.length === 2) {
    const id = decodeURIComponent(seg[1]);
    const { data } = await db.from("counterparty_keys").select("kid, public_key, verified_at, verified_host").eq("counterparty", id);
    if (!data?.length) throw new HttpError(404, "not_found", `no keys registered for ${id}`);
    return json(200, { id, verified: data.every((k) => !!k.verified_at), keys: data.map((k) => ({ kid: k.kid, alg: "EdDSA", public_key: k.public_key, verified: !!k.verified_at, verified_host: k.verified_host })) }, { "cache-control": "public, max-age=300" });
  }

  // --- mandate requests ---
  if (method === "POST" && path === "/requests") {
    const b = await body<{ agent: { did: string; kid: string; runtime?: string }; draft: Omit<MandateDraft, "principal" | "agent"> & { purpose?: string }; sig: string }>(req);
    const key = b.agent?.kid ? await agentKey(b.agent.kid) : null;
    await rateLimit(req, "requests", 30);
    if (!key || key.did !== b.agent.did) throw new HttpError(401, "agent_unknown", "register the agent key at POST /agents first");
    // Outside development mode a principal is only ever shown requests from agents that proved control of their domain.
    if (!key.verified_at && !(await devMode())) throw new HttpError(403, "agent_unverified", "publish the agent key at https://<did:web host>/.well-known/warrant-agent.json and register again");
    if (!verifyJson(b.sig, { agent: b.agent, draft: b.draft }, unb64url(key.public_key))) throw new HttpError(401, "bad_signature", "sig must cover {agent, draft}");
    const d = b.draft;
    if (!Array.isArray(d?.scope?.may) || !Array.isArray(d?.scope?.counterparties)) throw new HttpError(400, "malformed", "draft.scope.may and counterparties are required");
    if (!d.delegation || d.delegation.attenuate !== true || !Number.isInteger(d.delegation.max_depth) || d.delegation.max_depth < 0 || d.delegation.max_depth > MAX_DEPTH) throw new HttpError(400, "malformed", "draft.delegation");
    const id = "req_" + ulid();
    const { error } = await db.from("requests").insert({ id, agent_did: b.agent.did, draft: { ...d, agent: { ...b.agent, verified: !!key.verified_at, verified_host: key.verified_host ?? null, operator: key.operator ?? null } } });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { request_id: id, consent_url: `${CONSENT_BASE}/${id}`, expires_in: 900 });
  }
  if (method === "GET" && seg[0] === "requests" && seg.length === 2) {
    const { data } = await db.from("requests").select("id, agent_did, draft, state, created_at, expires_at").eq("id", seg[1]).maybeSingle();
    if (!data) throw new HttpError(404, "not_found");
    // Verification is that of the key which signed this request, recorded when it was filed.
    const a = data.draft?.agent ?? {};
    const { count } = await db.from("mandates").select("id", { count: "exact", head: true }).eq("agent_did", data.agent_did);
    return json(200, { ...data, agent: { did: data.agent_did, operator: a.operator ?? null, verified: !!a.verified, verified_host: a.verified_host ?? null, mandates_issued: count ?? 0 }, issuer: ISSUER_DID });
  }
  if (method === "POST" && seg[0] === "requests" && seg[2] === "prepare") {
    const p = await requirePrincipal(req);
    const { data: r } = await db.from("requests").select("*").eq("id", seg[1]).maybeSingle();
    if (!r) throw new HttpError(404, "not_found");
    if (r.state !== "pending" && r.state !== "prepared") throw new HttpError(409, "request_closed", r.state);
    if (new Date(r.expires_at).getTime() < Date.now()) throw new HttpError(410, "request_expired");
    const b = await body<{ key: string; limits?: Partial<Mandate["limits"]>; exp?: number; max_depth?: number; may?: string[] }>(req);
    const keyInfo = publicKeyFromKid(b.key);
    if (!keyInfo) throw new HttpError(400, "malformed", "key must be key:<ed25519 public key> or p256:<compressed P-256 point>");
    const passkeys = await principalPasskeys(p);
    if (keyInfo.alg === "ES256" && !passkeys.some((k) => k.kid === b.key)) throw new HttpError(403, "unknown_passkey", "register the passkey at POST /passkeys first");
    const d = r.draft;
    const t = nowS();
    // The principal may only narrow what the agent asked for.
    const limits = { ...d.limits };
    for (const k of ["total", "per_txn", "confirm_over"] as const) {
      const v = b.limits?.[k];
      if (v === undefined) continue;
      if (!Number.isInteger(v) || v < 0) throw new HttpError(400, "malformed", `limits.${k}`);
      if (d.limits?.[k] !== undefined && v > d.limits[k]) throw new HttpError(400, "widened", `limits.${k} above what the agent asked for`);
      limits[k] = v;
    }
    const may = b.may ? d.scope.may.filter((a: string) => b.may!.includes(a)) : d.scope.may;
    if (may.length === 0) throw new HttpError(400, "malformed", "scope.may cannot be empty");
    const exp = Math.min(b.exp ?? d.exp ?? t + 7 * 86400, d.exp ?? Infinity, t + 90 * 86400);
    const max_depth = Math.min(b.max_depth ?? d.delegation.max_depth, d.delegation.max_depth);
    const id = r.mandate_id ?? mandateId();
    const unsigned: Mandate = {
      typ: "warrant/mandate",
      ver: "0.1",
      id,
      principal: { root: p.root, sub: p.sub, key: b.key, assertion: p.assertionToken },
      agent: { did: d.agent.did, ...(d.agent.runtime ? { runtime: d.agent.runtime } : {}) },
      scope: { may, ...(d.scope.may_not?.length ? { may_not: d.scope.may_not } : {}), counterparties: d.scope.counterparties },
      limits,
      delegation: { max_depth, attenuate: true },
      nbf: Math.max(d.nbf ?? t, t - 60),
      exp,
      revocation: `${PUBLIC_BASE}/r/${id}`,
      ledger: `${PUBLIC_BASE}/l/${id}`,
      sig: [],
    };
    const errs = validateShape(unsigned);
    if (errs.length) throw new HttpError(400, "malformed", errs.join("; "));
    const { error } = await db.from("requests").update({ state: "prepared", unsigned, mandate_id: id, principal_sub: p.sub }).eq("id", r.id);
    if (error) throw new HttpError(500, "db", error.message);
    const payload = signingPayload(unsigned, 0);
    return json(200, {
      request_id: r.id, mandate_id: id, unsigned,
      payload_to_sign: canonicalize(payload),
      alg: keyInfo.alg,
      // For passkeys: navigator.credentials.get({ publicKey: { challenge, rpId, allowCredentials } })
      challenge: webauthnChallenge(payload),
      rp_id: (await webauthnExpect(req)).rpId,
      allow_credentials: passkeys.filter((k) => k.kid === b.key).map((k) => ({ type: "public-key", id: k.credential_id })),
    });
  }
  if (method === "POST" && seg[0] === "requests" && seg[2] === "approve") {
    const p = await requirePrincipal(req);
    const { data: r } = await db.from("requests").select("*").eq("id", seg[1]).maybeSingle();
    if (!r) throw new HttpError(404, "not_found");
    if (r.state !== "prepared") throw new HttpError(409, "not_prepared", "call /prepare first");
    if (r.principal_sub !== p.sub) throw new HttpError(403, "wrong_principal");
    const b = await body<{ sig: unknown }>(req);
    const sig = asSignature(b.sig);
    if (!sig) throw new HttpError(400, "malformed", "sig must be an EdDSA value or { alg, value, webauthn? }");
    const unsigned = r.unsigned as Mandate;
    let mandate: Mandate;
    try { mandate = coSign(unsigned, sig, ISSUER_KEY, await webauthnExpect(req)); } catch (e) { throw new HttpError(400, (e as any).code ?? "bad_signature", (e as Error).message); }
    if (sig.webauthn) await db.from("passkeys").update({ last_used_at: new Date().toISOString() }).eq("kid", unsigned.principal.key);
    const token = encodeMandate(mandate);
    const { error } = await db.from("mandates").insert({
      id: mandate.id, root_id: mandate.id, parent_id: null, hop: 1, agent_did: mandate.agent.did,
      principal_root: p.root, principal_sub: p.sub, principal_org: mandate.principal.org?.id ?? null,
      ccy: mandate.limits.ccy ?? null, total_limit: mandate.limits.total ?? null,
      nbf: iso(mandate.nbf), exp: iso(mandate.exp), mandate, token,
    });
    if (error) throw new HttpError(500, "db", error.message);
    await db.from("requests").update({ state: "approved", decided_at: new Date().toISOString() }).eq("id", r.id);
    return json(201, { mandate_id: mandate.id, token, mandate });
  }
  if (method === "POST" && seg[0] === "requests" && seg[2] === "decline") {
    const p = await requirePrincipal(req);
    const { data: r } = await db.from("requests").select("state, principal_sub").eq("id", seg[1]).maybeSingle();
    if (!r) throw new HttpError(404, "not_found");
    if (r.state === "prepared" && r.principal_sub !== p.sub) throw new HttpError(403, "wrong_principal");
    const { error } = await db.from("requests").update({ state: "declined", decided_at: new Date().toISOString() }).eq("id", seg[1]).in("state", ["pending", "prepared"]);
    if (error) throw new HttpError(500, "db", error.message);
    return json(200, { request_id: seg[1], state: "declined" });
  }
  // Agents poll the request to collect the token once approved.
  if (method === "GET" && seg[0] === "requests" && seg[2] === "token") {
    const { data: r } = await db.from("requests").select("state, mandate_id, agent_did").eq("id", seg[1]).maybeSingle();
    if (!r) throw new HttpError(404, "not_found");
    // Only the agent that asked may collect: Warrant-Agent: <kid>:<unix seconds>:<sig over {poll: <request id>, at}>
    const h = /^(.+):(\d{9,11}):([A-Za-z0-9_-]+)$/.exec(req.headers.get("warrant-agent") ?? "");
    if (!h) throw new HttpError(401, "agent_required", "send Warrant-Agent: <kid>:<unix seconds>:<signature over {poll, at}>");
    const pollKey = await agentKey(h[1]);
    if (!pollKey || pollKey.did !== r.agent_did) throw new HttpError(403, "forbidden", "this request was made by another agent");
    if (Math.abs(nowS() - Number(h[2])) > 300) throw new HttpError(401, "stale", "the poll signature is more than five minutes old");
    if (!verifyJson(h[3], { poll: seg[1], at: Number(h[2]) }, unb64url(pollKey.public_key))) throw new HttpError(401, "bad_signature", "sig must cover {poll, at}");
    if (r.state !== "approved") return json(200, { state: r.state });
    const m = await loadMandate(r.mandate_id);
    return json(200, { state: "approved", mandate_id: m.id, token: m.token });
  }

  // --- sub-mandates ---
  if (method === "POST" && path === "/mandates") {
    const b = await body<{ token: string }>(req);
    let sub: Mandate;
    try { sub = decodeMandate(b.token); } catch (e) { throw new HttpError(400, "malformed", (e as Error).message); }
    if (!sub.parent) throw new HttpError(400, "malformed", "hop-1 mandates are issued through /requests");
    const parentRow = await loadMandate(sub.parent);
    const parent = parentRow.mandate as Mandate;
    if (parentRow.status !== "active") throw new HttpError(409, "revoked", "parent is not active");
    if (parentRow.hop >= MAX_DEPTH + 1) throw new HttpError(400, "widened", "max depth reached");
    const v = checkAttenuation(parent, sub, Number((await loadMandate(parentRow.root_id)).spent));
    if (v.length) throw new HttpError(400, "widened", v.join("; "));
    if (sub.sig.length !== parent.sig.length + 1) throw new HttpError(400, "bad_chain");
    for (let i = 0; i < parent.sig.length; i++) if (canonicalize(sub.sig[i]) !== canonicalize(parent.sig[i])) throw new HttpError(400, "bad_chain", `signature ${i} differs from parent`);
    const hop = sub.sig[sub.sig.length - 1];
    if (hop.by !== "agent" || hop.did !== parent.agent.did || !hop.kid.startsWith(parent.agent.did + "#")) throw new HttpError(400, "bad_signature", `hop must be signed by ${parent.agent.did}`);
    const key = await agentKey(hop.kid);
    if (!key) throw new HttpError(401, "agent_unknown", `register ${hop.kid} at POST /agents`);
    if (!verifyJson(hop.value, signingPayload(sub, sub.sig.length - 1), unb64url(key.public_key))) throw new HttpError(400, "bad_signature");
    const { error } = await db.from("mandates").insert({
      id: sub.id, root_id: parentRow.root_id, parent_id: parent.id, hop: parentRow.hop + 1, agent_did: sub.agent.did,
      principal_root: sub.principal.root, principal_sub: sub.principal.sub, principal_org: sub.principal.org?.id ?? null,
      ccy: sub.limits.ccy ?? null, total_limit: sub.limits.total ?? null, nbf: iso(sub.nbf), exp: iso(sub.exp), mandate: sub, token: encodeMandate(sub),
    });
    if (error) throw new HttpError(error.code === "23505" ? 409 : 500, "db", error.message);
    return json(201, { mandate_id: sub.id, root_id: parentRow.root_id, hop: parentRow.hop + 1 });
  }

  // --- principal views ---
  if (method === "GET" && path === "/mandates") {
    const p = await requirePrincipal(req);
    const { data } = await db.from("mandates").select("id, root_id, parent_id, hop, agent_did, status, spent, ccy, total_limit, nbf, exp, created_at, revoked_at").eq("principal_root", p.root).eq("principal_sub", p.sub).order("created_at", { ascending: false });
    const dids = [...new Set((data ?? []).map((m) => m.agent_did))];
    const { data: ak } = dids.length ? await db.from("agent_keys").select("did, operator, verified_at, verified_host").in("did", dids) : { data: [] as any[] };
    const agents = Object.fromEntries((ak ?? []).map((a) => [a.did, { operator: a.operator, verified: !!a.verified_at, verified_host: a.verified_host }]));
    return json(200, { mandates: data ?? [], agents });
  }
  if (method === "GET" && seg[0] === "mandates" && seg.length >= 2) {
    const p = await requirePrincipal(req);
    const row = await loadMandate(seg[1]);
    if (row.principal_root !== p.root || row.principal_sub !== p.sub) throw new HttpError(403, "forbidden");
    const root = row.root_id === row.id ? row : await loadMandate(row.root_id);
    if (seg[2] === "ledger") {
      const { data } = await db.from("ledger").select("ref, seq, prev, hash, decision, reason, amount, counterparty, record, at").eq("root_id", row.root_id).order("seq", { ascending: false }).limit(200);
      return json(200, { root_id: row.root_id, records: data ?? [] });
    }
    if (seg[2] === "export") {
      const { data: tree } = await db.from("mandates").select("id, parent_id, hop, agent_did, status, mandate, token").eq("root_id", row.root_id).order("hop");
      const { data: records } = await db.from("ledger").select("record, hash, seq").eq("root_id", row.root_id).order("seq");
      const { data: revs } = await db.from("revocations").select("*").eq("root_id", row.root_id);
      const head = records?.length ? records[records.length - 1].hash : null;
      const exportBody = { issuer: ISSUER_DID, root_id: row.root_id, generated_at: nowS(), principal: { root: row.principal_root, sub: row.principal_sub }, mandates: tree, ledger: records?.map((r) => r.record) ?? [], chain_head: head, revocations: revs ?? [] };
      return json(200, { ...exportBody, sig: { kid: ISSUER_KEY.kid, value: signJson(exportBody, ISSUER_KEY.secretKey) } });
    }
    if (seg.length === 2) {
      const { data: children } = await db.from("mandates").select("id, agent_did, hop, status").eq("parent_id", row.id);
      const { data: pending } = await db.from("confirmations").select("ref, action_type, amount, counterparty, created_at, expires_at").eq("root_id", row.root_id).eq("state", "pending");
      const { count } = await db.from("ledger").select("ref", { count: "exact", head: true }).eq("root_id", row.root_id);
      return json(200, { ...row, status_signed: await treeStatus(root), children: children ?? [], pending_confirmations: pending ?? [], ledger_count: count ?? 0 });
    }
  }
  if (method === "POST" && seg[0] === "mandates" && seg[2] === "revoke") {
    const row = await loadMandate(seg[1]);
    const b = await body<{ reason?: string; agent?: { kid: string; sig: string } }>(req).catch(() => ({} as any));
    let by: string;
    if (b.agent) {
      // An agent may revoke a mandate it holds or one it issued.
      const key = await agentKey(b.agent.kid);
      if (!key) throw new HttpError(401, "agent_unknown");
      if (!verifyJson(b.agent.sig, { revoke: row.id }, unb64url(key.public_key))) throw new HttpError(401, "bad_signature", "sig must cover {revoke: <id>}");
      const parentDid = row.parent_id ? (await loadMandate(row.parent_id)).agent_did : null;
      if (key.did !== row.agent_did && key.did !== parentDid) throw new HttpError(403, "forbidden", "agent neither holds nor issued this mandate");
      by = `agent:${key.did}`;
    } else {
      const p = await requirePrincipal(req);
      if (row.principal_root !== p.root || row.principal_sub !== p.sub) throw new HttpError(403, "forbidden");
      by = "principal";
    }
    const { data, error } = await db.rpc("revoke_tree", { p_mandate_id: row.id, p_by: by, p_reason: b.reason ?? null });
    if (error) throw new HttpError(500, "db", error.message);
    return json(200, { revoked: data ?? [], by, at: nowS() });
  }

  // --- status & revocation list (public) ---
  if (method === "GET" && seg[0] === "r" && seg.length === 2) {
    const row = await loadMandate(seg[1]);
    const root = row.root_id === row.id ? row : await loadMandate(row.root_id);
    const s = await treeStatus(root);
    return json(200, s, { "cache-control": `public, max-age=${s.status.ttl}` });
  }
  if (method === "GET" && path === "/revocations") {
    const since = new Date(Date.now() - 7 * 86400 * 1000).toISOString();
    const { data } = await db.from("revocations").select("mandate_id, root_id, at").gte("at", since).order("at", { ascending: false });
    const list = { issuer: ISSUER_DID, asof: nowS(), window_days: 7, revoked: (data ?? []).map((r) => ({ id: r.mandate_id, root: r.root_id, at: Math.floor(new Date(r.at).getTime() / 1000) })) };
    return json(200, { ...list, sig: { kid: ISSUER_KEY.kid, value: signJson(list, ISSUER_KEY.secretKey) } }, { "cache-control": "public, max-age=60" });
  }

  // --- hosted verifier ---
  if (method === "POST" && path === "/verify") {
    await rateLimit(req, "verify", 240);
    const b = await body<{ chain: (string | Mandate)[]; action: Action; counterparty: string; record?: boolean; confirm?: string; auth?: { kid: string; at: number; sig: string } }>(req);
    if (!Array.isArray(b.chain) || !b.chain.length || !b.action || !b.counterparty) throw new HttpError(400, "malformed", "chain[], action and counterparty are required");
    // The caller proves it is the counterparty it names. Development mode lets a name with no registered key through.
    if (b.auth) {
      const pk = await counterpartyKey(b.counterparty, String(b.auth.kid));
      if (!Number.isInteger(b.auth.at) || Math.abs(nowS() - b.auth.at) > 300) throw new HttpError(401, "stale", "auth.at is more than five minutes off");
      if (!verifyJson(String(b.auth.sig), { verify: b.action.hash, counterparty: b.counterparty, at: b.auth.at }, pk)) throw new HttpError(401, "bad_signature", "auth.sig must cover {verify: action.hash, counterparty, at}");
    } else if (b.record !== false) {
      const { count } = await db.from("counterparty_keys").select("kid", { count: "exact", head: true }).eq("counterparty", b.counterparty);
      if ((count ?? 0) > 0 || !(await devMode())) throw new HttpError(401, "counterparty_required", `sign the call as ${b.counterparty}: auth { kid, at, sig over {verify: action.hash, counterparty, at} }`);
    }
    b.action.counterparty = b.counterparty; // the verdict is for the caller's own name, whatever the body claims
    let chain: Mandate[];
    try { chain = b.chain.map((c) => (typeof c === "string" ? decodeMandate(c) : c)); } catch (e) { throw new HttpError(400, "malformed", (e as Error).message); }
    const { data: agents } = await db.from("agent_keys").select("kid, public_key");
    const { data: roots } = await db.from("roots").select("id, kid, public_key");
    const keyMap = new Map<string, Uint8Array>([[ISSUER_KEY.kid, ISSUER_KEY.publicKey]]);
    for (const a of agents ?? []) keyMap.set(a.kid, unb64url(a.public_key));
    for (const r of roots ?? []) keyMap.set(r.kid, unb64url(r.public_key));
    const trustedRoots = Object.fromEntries((roots ?? []).map((r) => [r.id, { publicKey: unb64url(r.public_key) }]));
    // A retry of an action the principal has confirmed: allow it once, without a second ledger record.
    let confirmedHash: string | undefined;
    if (b.confirm) {
      const { data: c } = await db.from("confirmations").select("state, action_hash, mandate_id").eq("ref", b.confirm).maybeSingle();
      if (c?.state === "allow" && c.action_hash === b.action.hash && c.mandate_id === chain[chain.length - 1].id) confirmedHash = c.action_hash;
    }
    // The verdict is computed from the tree's state and recorded against the same state. If another record lands in
    // between (prev moves, the total fills up, the tree is revoked) the append refuses and the verdict is recomputed.
    for (let attempt = 0; ; attempt++) {
      const first = await loadMandate(chain[0].id);
      const rootRow = first.root_id === first.id ? first : await loadMandate(first.root_id);
      const status = await treeStatus(rootRow);
      const verdict = verifyAction(
        { chain, action: b.action, status },
        { now: nowS(), keys: (kid) => keyMap.get(kid) ?? principalKeyBytes(kid), trustedRoots, issuerId: ISSUER_DID, confirmedHash },
      );
      if (b.record === false) return json(200, { verdict });
      if (confirmedHash && verdict.decision === "allow") {
        // A confirmation is good for one action.
        const { data: used } = await db.from("confirmations").update({ redeemed_at: new Date().toISOString() }).eq("ref", b.confirm!).is("redeemed_at", null).select("ref");
        if (!used?.length) return json(200, { verdict: { ...verdict, decision: "deny", reason: "replayed" }, ledger: null, note: "this confirmation has already been used" });
        return json(200, { verdict, ledger: { ref: b.confirm, seq: -1, hash: "", confirm_ref: b.confirm }, note: "confirmed action; the principal's reply is the ledger record" });
      }
      // Hop-1 ids not in our store cannot be ledgered; verdicts with a malformed/bad chain still return without a record.
      if (verdict.reason === "malformed" || verdict.reason === "bad_chain" || verdict.reason === "bad_signature") return json(200, { verdict, ledger: null });
      const { data: actingRow } = await db.from("mandates").select("id").eq("id", chain[chain.length - 1].id).maybeSingle();
      if (!actingRow) return json(200, { verdict, ledger: null, note: "acting mandate is not registered with this issuer; register sub-mandates at POST /mandates to get them ledgered" });
      const rec = signRecordAsVerifier(buildRecord({ verdict, chain, action: b.action, status, counterparty: b.counterparty, prev: await lastHash(rootRow.root_id) }), ISSUER_KEY);
      try {
        return json(200, { verdict, ledger: await appendRecord(rec, rootRow.root_id) });
      } catch (e) {
        if (e instanceof HttpError && e.code === "replayed") return json(200, { verdict: { ...verdict, decision: "deny", reason: "replayed" }, ledger: null, note: e.message });
        if (attempt < 4 && e instanceof HttpError && e.status === 409 && e.code !== "duplicate_ref") continue;
        throw e;
      }
    }
  }

  // --- ledger (counterparties) ---
  if (method === "POST" && seg[0] === "l" && seg.length === 2) {
    const rec = await body<LedgerRecord>(req);
    const row = await loadMandate(seg[1]);
    const rootId = row.root_id;
    if (rec.mandate?.root !== rootId) throw new HttpError(400, "malformed", `record.mandate.root must be ${rootId}`);
    const acting = await loadMandate(rec.mandate.id);
    if (acting.root_id !== rootId) throw new HttpError(400, "malformed", "acting mandate is not in this tree");
    if (!rec.sig?.verifier || !/^[^ ]+:[A-Za-z0-9_-]+$/.test(rec.sig.verifier)) throw new HttpError(400, "malformed", "sig.verifier required as <kid>:<sig>");
    if (rec.sig.issuer) throw new HttpError(400, "malformed", "sig.issuer is added by the issuer");
    // The record must be signed by a key registered for the counterparty it names.
    if (typeof rec.counterparty !== "string" || !rec.action?.hash) throw new HttpError(400, "malformed", "counterparty and action.hash are required");
    const v = tagged(rec.sig.verifier);
    if (!verifyJson(v.sig, recordBody(rec), await counterpartyKey(rec.counterparty, v.kid))) throw new HttpError(400, "bad_signature", "sig.verifier does not verify against " + v.kid);
    // The agent's signature must cover this action hash for this counterparty, under a registered key of the acting agent.
    const { data: akeys } = await db.from("agent_keys").select("kid, public_key").eq("did", acting.agent_did);
    const agentOk = (akeys ?? []).some((k) => verifyRaw(rec.sig.agent, actionSigningInput(rec.action.hash, rec.counterparty), unb64url(k.public_key)));
    if (!agentOk) throw new HttpError(400, "bad_signature", `sig.agent does not verify for this action at ${rec.counterparty} against any registered key of ${acting.agent_did}`);
    if (!["allow", "confirm", "deny"].includes(rec.decision)) throw new HttpError(400, "malformed", "decision");
    if (rec.decision === "allow" && rec.action.amount !== undefined) {
      // Refuse a counterparty posting an allow that the tree cannot afford; the verifier should have denied.
      const root = await loadMandate(rootId);
      if (root.total_limit !== null && Number(root.spent) + (rec.action.amount ?? 0) > Number(root.total_limit)) throw new HttpError(409, "over_limit", "tree total exceeded");
    }
    return json(201, await appendRecord(rec, rootId));
  }

  // --- confirmations ---
  if (method === "GET" && seg[0] === "confirm" && seg.length === 2) {
    const { data: c } = await db.from("confirmations").select("ref, state, mandate_id, action_type, amount, counterparty, action_hash, replied_at, expires_at, reply_sig").eq("ref", seg[1]).maybeSingle();
    if (!c) throw new HttpError(404, "not_found");
    if (c.state === "pending" && new Date(c.expires_at).getTime() < Date.now()) {
      await db.from("confirmations").update({ state: "expired" }).eq("ref", c.ref).eq("state", "pending");
      c.state = "expired";
    }
    return json(200, { ...c, decision: c.state === "allow" ? "allow" : c.state === "pending" ? "confirm" : "deny" });
  }
  if (method === "POST" && seg[0] === "confirm" && seg[2] === "redeem") {
    const b = await body<{ kid: string; sig: string }>(req);
    const { data: c } = await db.from("confirmations").select("ref, state, counterparty").eq("ref", seg[1]).maybeSingle();
    if (!c) throw new HttpError(404, "not_found");
    if (!verifyJson(String(b.sig), { redeem: c.ref }, await counterpartyKey(c.counterparty, String(b.kid)))) throw new HttpError(401, "bad_signature", "sig must cover {redeem: <ref>}");
    if (c.state !== "allow") throw new HttpError(409, "not_allowed", c.state);
    const { data: used } = await db.from("confirmations").update({ redeemed_at: new Date().toISOString() }).eq("ref", c.ref).is("redeemed_at", null).select("ref");
    if (!used?.length) throw new HttpError(409, "replayed", "this confirmation has already been used");
    return json(200, { ref: c.ref, redeemed: true });
  }
  if (method === "POST" && seg[0] === "confirm" && seg[2] === "reply") {
    const p = await requirePrincipal(req);
    const { data: c } = await db.from("confirmations").select("*").eq("ref", seg[1]).maybeSingle();
    if (!c) throw new HttpError(404, "not_found");
    const row = await loadMandate(c.mandate_id);
    if (row.principal_root !== p.root || row.principal_sub !== p.sub) throw new HttpError(403, "forbidden");
    if (c.state !== "pending") throw new HttpError(409, "already_answered", c.state);
    if (new Date(c.expires_at).getTime() < Date.now()) throw new HttpError(410, "expired");
    const b = await body<{ reply: "allow" | "deny"; sig: unknown }>(req);
    if (b.reply !== "allow" && b.reply !== "deny") throw new HttpError(400, "malformed", "reply");
    const m = row.mandate as Mandate;
    const sig = asSignature(b.sig);
    const keyInfo = publicKeyFromKid(m.principal.key);
    if (!sig || !keyInfo) throw new HttpError(400, "malformed", "sig");
    const signedBody = { confirm: c.ref, mandate: c.mandate_id, action_hash: c.action_hash, amount: c.amount, reply: b.reply };
    if (sig.alg !== keyInfo.alg || !verifySignatureEntry({ by: "principal", kid: m.principal.key, ...sig }, signedBody, keyInfo.publicKey, await webauthnExpect(req)))
      throw new HttpError(400, "bad_signature", "sig must cover " + canonicalize(signedBody) + (keyInfo.alg === "ES256" ? " (WebAuthn challenge = base64url(sha256 of that))" : ""));
    const replySigStored = typeof b.sig === "string" ? b.sig : JSON.stringify(sig);
    if (b.reply === "allow" && c.amount !== null) {
      // Record first: if the amount no longer fits the total, or the mandate was revoked meanwhile, the confirm stays unanswered.
      const { error: led } = await db.rpc("append_ledger", {
        p_ref: "led_" + ulid(), p_root_id: c.root_id, p_mandate_id: c.mandate_id,
        p_prev: await lastHash(c.root_id),
        p_hash: hashJson({ confirm: c.ref, reply: "allow", sig: replySigStored }), p_decision: "allow", p_reason: null, p_amount: c.amount, p_counterparty: c.counterparty,
        p_record: { kind: "confirm_reply", confirm: c.ref, ledger_ref: c.ledger_ref, reply: "allow", principal_sig: replySigStored, at: Date.now() }, p_at: new Date().toISOString(), p_bump_spend: true,
      });
      if (led) {
        if (led.message.includes("over_limit")) throw new HttpError(409, "over_limit", "allowing this would take the mandate over its total");
        if (led.message.includes("not_active")) throw new HttpError(409, "revoked", "the mandate is no longer active");
        if (led.message.includes("prev_mismatch")) throw new HttpError(409, "retry", "another action was recorded at the same moment; answer again");
        throw new HttpError(500, "db", led.message);
      }
    }
    const { error } = await db.from("confirmations").update({ state: b.reply, reply_sig: replySigStored, replied_at: new Date().toISOString() }).eq("ref", c.ref).eq("state", "pending");
    if (error) throw new HttpError(500, "db", error.message);
    return json(200, { ref: c.ref, state: b.reply });
  }

  throw new HttpError(404, "no_route", `${method} ${path}`);
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  // Strip the function prefix whether called as /functions/v1/warrant/... or behind a custom domain as /....
  const path = url.pathname.replace(/^\/functions\/v1\/warrant/, "").replace(/^\/warrant/, "") || "/";
  try {
    return await route(req, path);
  } catch (e) {
    if (e instanceof HttpError) return json(e.status, { error: e.code, message: e.message });
    console.error(e);
    return json(500, { error: "internal", message: (e as Error).message });
  }
});
