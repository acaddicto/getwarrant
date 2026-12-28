// Warrant issuer v0.2 — a single Supabase Edge Function that serves the issuer API.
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
//   POST /requests/own                     a person starts a mandate for an agent themselves  { agent: { did }, draft } (principal auth)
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
//   POST /dev/assertion                    { sub } → a demo-wallet sign-in; only while the demo-wallet root is seeded
//   POST /auth/oidc/start                  { root } → where to send the browser to sign in with that provider
//   POST /auth/oidc                        { root, id_token } → a session, once the provider's id token checks out
//   POST /session/end                      sign out; { everywhere: true } ends every session of the principal (principal auth)
//   POST /counterparties/hook              { id, kid, url, at, sig } → where to push revocations for that counterparty
//   POST /counterparties/usage             { id, kid, at, sig, months? } → that counterparty's verified actions by month
//   GET  /health                           200 when the issuer can reach its database, 503 otherwise
//   POST /mandates                         agent registers a sub-mandate it issued            { token }
//   GET  /mandates                         principal's mandates                                (principal auth)
//   GET  /mandates/:id/token               the agent a mandate names collects its token       (Warrant-Agent signature over {poll: id, at})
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
// Auth: principals authenticate with `Authorization: Warrant-Principal <session token>` (from a sign-in), or with a
// root assertion token issued directly by a root this issuer accepts.
// Agents sign their requests with a registered key, including the token poll (Warrant-Agent: <kid>:<at>:<sig>).
// Counterparties sign ledger records with a registered key. Status routes are public.

import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { AsyncLocalStorage } from "node:async_hooks";
import { createClient } from "@supabase/supabase-js";
import { sha256 } from "@noble/hashes/sha2.js";
import { discover, OidcError, verifyIdToken, type OidcProvider } from "./oidc.ts";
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
  SPEC_VERSION,
  patternCovers,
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
// Key rotation: set a new WARRANT_ISSUER_SECRET, give it a new fragment in WARRANT_ISSUER_KID (k2, k3, …) and list
// the public half of every earlier key in WARRANT_ISSUER_RETIRED as "<fragment>:<base64url public key>", comma
// separated. Mandates signed by a retired key keep verifying; leave a key out of the list to disown it.
const ISSUER_SECRET = unb64url(env("WARRANT_ISSUER_SECRET"));
const ISSUER_KEY: KeyPair = keyPairFromSecret(`${ISSUER_DID}#${env("WARRANT_ISSUER_KID", false) || "k1"}`, ISSUER_SECRET);
const RETIRED_KEYS = env("WARRANT_ISSUER_RETIRED", false).split(",").map((s) => s.trim()).filter(Boolean).map((s) => {
  const i = s.indexOf(":");
  return { kid: `${ISSUER_DID}#${s.slice(0, i)}`, publicKey: unb64url(s.slice(i + 1)) };
}).filter((k) => k.publicKey.length === 32 && k.kid !== ISSUER_KEY.kid);
// Verified actions a counterparty may record each month before any charge, unless its plan says otherwise.
const FREE_ACTIONS = Math.max(0, Number(env("WARRANT_FREE_ACTIONS", false)) || 1000);
const STATUS_TTL_S = Math.min(300, Math.max(5, Number(env("WARRANT_STATUS_TTL", false)) || 30));
const SESSION_S = 3600;
const CONSENT_BASE = env("WARRANT_CONSENT_BASE", false) || `${PUBLIC_BASE}/consent`;
// The page where a counterparty reads its usage in a browser. It lives beside the consent page, so there is none while that is unset.
const USAGE_PAGE = new URL(CONSENT_BASE).host !== SUPA_HOST ? new URL("/usage", CONSENT_BASE).href : "";
// WebAuthn relying party: the host the consent page is served from.
const RP_ID = env("WARRANT_RP_ID", false) || new URL(CONSENT_BASE).hostname;
const WEBAUTHN_ORIGIN = env("WARRANT_WEBAUTHN_ORIGIN", false) || new URL(CONSENT_BASE).origin;
const WEBAUTHN_EXPECT = { origin: WEBAUTHN_ORIGIN, rpId: RP_ID };
// Extra origins allowed to host the consent page (comma-separated), e.g. https://getwarrant.dev
const ALLOWED_ORIGINS = env("WARRANT_ALLOWED_ORIGINS", false).split(",").map((s) => s.trim()).filter(Boolean);

// A request that could not reach the database must not be answered as if the database were empty. Every database
// call goes through this fetch; a failure is noted against the request in flight and the response becomes a 503.
const inFlight = new AsyncLocalStorage<{ dbFailed: boolean }>();
const dbFailed = () => { const c = inFlight.getStore(); if (c) c.dbFailed = true; };
const dbFetch: typeof fetch = async (input, init) => {
  let r: Response;
  try { r = await fetch(input, init); } catch (e) { dbFailed(); throw e; }
  if (r.status >= 500) dbFailed();
  else if (r.status === 406 || r.status === 404) {
    // PGRST106: the warrant schema is not exposed. PGRST202/205: a function or table is missing (migration not applied).
    const j = await r.clone().json().catch(() => null);
    if (["PGRST106", "PGRST202", "PGRST205"].includes(j?.code)) dbFailed();
  }
  return r;
};
const db = createClient(env("SUPABASE_URL"), env("SUPABASE_SERVICE_ROLE_KEY"), { db: { schema: "warrant" }, auth: { persistSession: false }, global: { fetch: dbFetch } });
declare const EdgeRuntime: { waitUntil(p: Promise<unknown>): void } | undefined;
/** Let work finish after the response has gone out, where the runtime allows it. */
const background = (p: Promise<unknown>) => { try { EdgeRuntime!.waitUntil(p); } catch { /* not on the edge runtime: the promise simply runs */ } };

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

/**
 * The key this issuer vouches with for a provider it bridges (an OpenID Connect root). Derived from the issuer
 * secret, so there is nothing more to store or lose; the public half is written to the root's row.
 */
function bridgeKey(rootId: string): KeyPair {
  const pre = new TextEncoder().encode(`warrant-root|${rootId}|`);
  const seed = new Uint8Array(pre.length + ISSUER_SECRET.length);
  seed.set(pre, 0); seed.set(ISSUER_SECRET, pre.length);
  return keyPairFromSecret(`${rootId}:bridge-1`, sha256(seed));
}
/** Fills in the key of a bridged root the operator has just added. */
async function withBridgeKey(root: any) {
  if (!root?.oidc) return root;
  const k = bridgeKey(root.id), pub = b64url(k.publicKey);
  if (root.public_key !== pub || root.kid !== k.kid) {
    await db.from("roots").update({ public_key: pub, kid: k.kid }).eq("id", root.id);
    root = { ...root, public_key: pub, kid: k.kid };
  }
  return root;
}
async function trustedRoot(rootId: string) {
  const { data } = await db.from("roots").select("*").eq("id", rootId).maybeSingle();
  return withBridgeKey(data);
}
const sha256Hex = (s: string) => [...sha256(new TextEncoder().encode(s))].map((b) => b.toString(16).padStart(2, "0")).join("");
async function startSession(root: string, sub: string, level: string, display: string | null) {
  const token = "wps_" + randomB64();
  const { error } = await db.from("sessions").insert({ id: sha256Hex(token), principal_root: root, principal_sub: sub, level, display, expires_at: new Date(Date.now() + SESSION_S * 1000).toISOString() });
  if (error) throw new HttpError(500, "db", error.message);
  return token;
}

const DEMO_ROOT_KEY = kpFromSecret("demo-wallet:signer-1", new Uint8Array(32).map((_, i) => (i * 11 + 100 * 29) % 256));
/** Development mode is "the demo-wallet root is seeded". Remove that row and every dev allowance below goes away. */
async function devMode(): Promise<boolean> {
  const root = await trustedRoot("demo-wallet");
  return !!root && root.public_key === b64url(DEMO_ROOT_KEY.publicKey);
}
/**
 * The assertion a mandate carries has to stay valid for as long as the mandate does. For a root this issuer holds
 * the key of (a bridged provider, the demo wallet) one is written for exactly that long. A principal who came with
 * an assertion from an outside root keeps it, and the mandate cannot outlive it.
 */
async function mandateAssertion(p: PrincipalCtx, exp: number): Promise<{ assertion: string; exp: number }> {
  const root = await trustedRoot(p.root);
  const key = root?.oidc ? bridgeKey(p.root) : p.root === "demo-wallet" && (await devMode()) ? DEMO_ROOT_KEY : null;
  if (key) return { assertion: issueRootAssertion({ root: p.root, sub: p.sub, aud: ISSUER_DID, level: p.level, iat: nowS(), exp: exp + 600 }, key), exp };
  if (!p.assertionToken || !p.assertionExp) throw new HttpError(403, "principal_unverified", `root ${p.root} must supply its own assertion`);
  return { assertion: p.assertionToken, exp: Math.min(exp, p.assertionExp) };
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

/** What the pages offer on their sign-in screen. */
async function signInOptions() {
  const { data } = await db.from("roots").select("id, kind, max_level, oidc, label");
  const dev = await devMode();
  return (data ?? []).filter((r) => r.oidc || (r.id === "demo-wallet" && dev)).map((r) => ({ root: r.id, kind: r.oidc ? "oidc" : "demo", label: r.label ?? r.id, level: r.max_level }));
}

/**
 * Where a passkey-signed mandate may have been signed: this issuer's consent origins (and localhost in development).
 * A signature made on any other page gets expectations it cannot meet.
 */
async function mandateOrigin(root: Mandate): Promise<{ origin?: string; rpId?: string } | undefined> {
  const w = root?.sig?.[0]?.webauthn;
  if (!w) return undefined;
  let origin = "", host = "";
  try { origin = String(JSON.parse(new TextDecoder().decode(unb64url(w.clientDataJSON))).origin); host = new URL(origin).hostname; } catch { /* falls through */ }
  const ok = origin === WEBAUTHN_ORIGIN || ALLOWED_ORIGINS.includes(origin) || ((host === "localhost" || host === "127.0.0.1") && (await devMode()));
  return ok ? { origin, rpId: host } : WEBAUTHN_EXPECT;
}

/** Fixed-window limit per client address. If the counter cannot be read the request is refused, not waved through. */
async function rateLimit(req: Request, name: string, max: number, windowS = 60) {
  const ip = (req.headers.get("x-forwarded-for") ?? "").split(",")[0].trim() || "unknown";
  const { data, error } = await db.rpc("rate_hit", { p_key: `${name}|${ip}`, p_window_s: windowS, p_max: max });
  if (error) throw new HttpError(503, "unavailable", "the request counter is unavailable; try again shortly");
  if (data === false) throw new HttpError(429, "rate_limited", `too many ${name} requests; retry in ${windowS}s`);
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
  const doc = (await wellKnown(host, "warrant-agent.json")).doc;
  if (doc?.did !== did || !Array.isArray(doc.keys)) return null;
  if (!doc.keys.some((k: any) => k?.kid === kid && k?.public_key === publicKey)) return null;
  return { host, operator: typeof doc.operator === "string" ? doc.operator.slice(0, 80) : null };
}

/** doc is null when the host does not publish the file. reachable is false when the host could not be asked at all. */
async function wellKnown(host: string, file: string): Promise<{ doc: any; reachable: boolean }> {
  let r: Response;
  try {
    r = await fetch(`https://${host}/.well-known/${file}`, { redirect: "error", signal: AbortSignal.timeout(4000), headers: { accept: "application/json" } });
  } catch {
    return { doc: null, reachable: false };
  }
  if (r.status >= 500 || r.status === 429) return { doc: null, reachable: false };
  if (!r.ok) return { doc: null, reachable: true };
  try {
    const text = await r.text();
    return { doc: text.length > 65536 ? null : JSON.parse(text), reachable: true };
  } catch {
    return { doc: null, reachable: true };
  }
}

// A domain proof is good for a day. After that the domain is asked again the next time the key is used: if it no
// longer lists the key, the key stops being verified at once; if the domain cannot be reached, the last good answer
// stands for a week and then lapses.
const RECHECK_MS = 24 * 3600_000, GRACE_MS = 7 * 86400_000;
const recheckAfter = new Map<string, number>();
async function fresh(table: "agent_keys" | "counterparty_keys", row: any): Promise<any> {
  if (!row?.verified_at || !row.verified_host || row.approved_by) return row;
  const last = new Date(row.checked_at ?? row.verified_at).getTime();
  if (Date.now() - last < RECHECK_MS || (recheckAfter.get(row.kid) ?? 0) > Date.now()) return row;
  const agent = table === "agent_keys";
  const { doc, reachable } = await wellKnown(row.verified_host, agent ? "warrant-agent.json" : "warrant-counterparty.json");
  const listed = !!doc && (agent ? doc.did === row.did : doc.id === row.counterparty) && Array.isArray(doc.keys) && doc.keys.some((k: any) => k?.kid === row.kid && k?.public_key === row.public_key);
  if (listed) {
    const checked_at = new Date().toISOString();
    await db.from(table).update({ checked_at }).eq("kid", row.kid);
    return { ...row, checked_at };
  }
  if (!reachable && Date.now() - last < GRACE_MS) {
    recheckAfter.set(row.kid, Date.now() + 5 * 60_000);
    return row;
  }
  await db.from(table).update({ verified_at: null, verified_host: null }).eq("kid", row.kid);
  return { ...row, verified_at: null, verified_host: null };
}
/** An agent's keys as they stand now. Outside development mode only keys whose domain still publishes them count. */
async function agentKeysFor(did: string): Promise<any[]> {
  const { data } = await db.from("agent_keys").select("*").eq("did", did);
  const rows = await Promise.all((data ?? []).map((r) => fresh("agent_keys", r)));
  return (await devMode()) ? rows : rows.filter((r) => r.verified_at);
}

/**
 * Domain control for a counterparty named api:<host>: the host must publish the key at /.well-known/warrant-counterparty.json
 * as { "id": "api:<host>", "keys": [{ "kid": "...", "public_key": "<base64url>" }] }. Other identifier schemes
 * (iata:…) have no domain to ask and stay unverified.
 */
async function proveCounterpartyKey(id: string, kid: string, publicKey: string): Promise<string | null> {
  const host = id.startsWith("api:") ? didWebHost("did:web:" + id.slice(4)) : null;
  if (!host) return null;
  const doc = (await wellKnown(host, "warrant-counterparty.json")).doc;
  if (doc?.id !== id || !Array.isArray(doc.keys)) return null;
  return doc.keys.some((k: any) => k?.kid === kid && k?.public_key === publicKey) ? host : null;
}

/** A counterparty's registered key, if `kid` belongs to `counterparty` and may be used on this issuer. */
async function counterpartyKey(counterparty: string, kid: string): Promise<Uint8Array> {
  const { data: row } = await db.from("counterparty_keys").select("*").eq("kid", kid).maybeSingle();
  const k = await fresh("counterparty_keys", row);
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
  display: string | null;
  /** Set when the principal signed in here. */
  session?: string;
  /** Set when the principal came with an assertion issued by the root itself. */
  assertionToken?: string;
  assertionExp?: number;
}
async function requirePrincipal(req: Request): Promise<PrincipalCtx> {
  const h = req.headers.get("authorization") ?? "";
  const m = /^Warrant-Principal\s+(\S+)$/i.exec(h);
  if (!m) throw new HttpError(401, "principal_required", "Authorization: Warrant-Principal <session or assertion>");
  if (m[1].startsWith("wps_")) {
    const id = sha256Hex(m[1]);
    const { data: s } = await db.from("sessions").select("*").eq("id", id).maybeSingle();
    if (!s || s.ended_at || new Date(s.expires_at).getTime() < Date.now()) throw new HttpError(401, "principal_unverified", "the session has ended; sign in again");
    if (!(await trustedRoot(s.principal_root))) throw new HttpError(401, "principal_unverified", `root ${s.principal_root} is no longer accepted`);
    return { root: s.principal_root, sub: s.principal_sub, level: s.level, display: s.display ?? null, session: id };
  }
  const parsed = parseRootAssertion(m[1]);
  if (!parsed) throw new HttpError(401, "principal_unverified", "assertion unparseable");
  const root = await trustedRoot(parsed.assertion.root);
  if (!root) throw new HttpError(401, "principal_unverified", `root ${parsed.assertion.root} not accepted`);
  if (!verifyJson(parsed.signature, parsed.assertion, unb64url(root.public_key))) throw new HttpError(401, "principal_unverified", "bad assertion signature");
  if (parsed.assertion.aud !== ISSUER_DID) throw new HttpError(401, "principal_unverified", `assertion audience ${parsed.assertion.aud} is not ${ISSUER_DID}`);
  if (parsed.assertion.exp < nowS()) throw new HttpError(401, "principal_unverified", "assertion expired");
  return { root: parsed.assertion.root, sub: parsed.assertion.sub, level: parsed.assertion.level, display: null, assertionToken: m[1], assertionExp: parsed.assertion.exp };
}

async function agentKey(kid: string) {
  const { data } = await db.from("agent_keys").select("*").eq("kid", kid).maybeSingle();
  return fresh("agent_keys", data);
}

async function loadMandate(id: string) {
  const { data } = await db.from("mandates").select("*").eq("id", id).maybeSingle();
  if (!data) throw new HttpError(404, "not_found", `mandate ${id}`);
  return data;
}

async function treeStatus(rootRow: any) {
  const expired = rootRow.status === "active" && new Date(rootRow.exp).getTime() < Date.now();
  const status = issueStatus(
    { id: rootRow.id, status: expired ? "expired" : rootRow.status, spent: Number(rootRow.spent), asof: nowS(), ttl: STATUS_TTL_S, reason: rootRow.revoke_reason ?? undefined },
    ISSUER_KEY,
  );
  return status;
}

// Countersign a verifier's record, append it to the tree's chain, bump spend, open a confirmation if needed.
/** Counts one verified action (or one dry run) for a counterparty. Metering never changes a verdict: a failure is logged. */
async function meter(counterparty: string, decision: string, hosted: boolean, dry = false) {
  const { error } = await db.rpc("bump_usage", { p_counterparty: counterparty, p_decision: decision, p_hosted: hosted, p_dry: dry });
  if (error) console.error("usage not counted for", counterparty, error.message);
}

async function appendRecord(rec: LedgerRecord, rootId: string, hosted = false) {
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
    if (error.message.includes("duplicate_action")) {
      await noteRefusal(rec, rootId, "replayed");
      throw new HttpError(409, "replayed", "this signed action is already recorded for the mandate; an agent repeating an action must describe it differently");
    }
    if (error.message.includes("over_limit")) throw new HttpError(409, "over_limit", "the tree total would be exceeded; another action was recorded first");
    if (error.message.includes("not_active")) throw new HttpError(409, "revoked", "the mandate is no longer active");
    throw new HttpError(500, "db", error.message);
  }
  await meter(rec.counterparty, rec.decision, hosted);
  if (rec.decision === "confirm") {
    const ref = rec.confirm?.ref ?? "cfm_" + ulid();
    await db.from("confirmations").insert({ ref, root_id: rootId, mandate_id: rec.mandate.id, ledger_ref: rec.ref, action_type: rec.action.type, amount: rec.action.amount ?? null, counterparty: rec.counterparty, action_hash: rec.action.hash, expires_at: new Date(Date.now() + 15 * 60_000).toISOString() });
    return { ref: rec.ref, seq, hash, issuer_sig: signed.sig.issuer, confirm_ref: ref, poll: `${PUBLIC_BASE}/confirm/${ref}` };
  }
  return { ref: rec.ref, seq, hash, issuer_sig: signed.sig.issuer };
}

/**
 * A refused attempt leaves a trace the principal can see: a deny record written and signed by the issuer. One per
 * action hash per minute, so repeating the attempt cannot be used to fill the ledger.
 */
async function noteRefusal(rec: LedgerRecord, rootId: string, reason: "replayed") {
  try {
    const since = new Date(Date.now() - 60_000).toISOString();
    const { data: seen } = await db.from("ledger").select("ref").eq("root_id", rootId).eq("decision", "deny").eq("reason", reason).eq("record->action->>hash", rec.action.hash).gt("at", since).limit(1);
    if (seen?.length) return;
    const body = { kind: "refused", reason, attempted_ref: rec.ref, mandate: rec.mandate, hop: rec.hop, agent: rec.agent, counterparty: rec.counterparty, action: rec.action, at: Date.now() };
    const record = { ...body, sig: { issuer: ISSUER_KEY.kid + ":" + signJson(body, ISSUER_KEY.secretKey) } };
    for (let i = 0; i < 3; i++) {
      const { error } = await db.rpc("append_ledger", {
        p_ref: "led_" + ulid(), p_root_id: rootId, p_mandate_id: rec.mandate.id, p_prev: await lastHash(rootId), p_hash: hashJson(body),
        p_decision: "deny", p_reason: reason, p_amount: rec.action.amount ?? null, p_counterparty: rec.counterparty, p_record: record, p_at: new Date().toISOString(), p_bump_spend: false,
      });
      if (!error || !error.message.includes("prev_mismatch")) return;
    }
  } catch (e) {
    console.error("could not record the refusal", e);
  }
}

/** Tell every counterparty that asked to be told, and that this tree may act at, that the tree (or part of it) is revoked. */
async function pushRevocation(rootId: string, revoked: string[]) {
  if (!revoked.length) return;
  const { data: root } = await db.from("mandates").select("mandate").eq("id", rootId).maybeSingle();
  const { data: hooks } = await db.from("counterparty_hooks").select("counterparty, url");
  const patterns: string[] = (root?.mandate as Mandate | undefined)?.scope?.counterparties ?? [];
  const targets = (hooks ?? []).filter((h) => patterns.some((p) => patternCovers(p, h.counterparty)));
  if (!targets.length) return;
  const body = { typ: "warrant/revocation", issuer: ISSUER_DID, root: rootId, revoked, at: nowS() };
  const payload = JSON.stringify({ ...body, sig: { kid: ISSUER_KEY.kid, value: signJson(body, ISSUER_KEY.secretKey) } });
  await Promise.allSettled(targets.map(async (h) => {
    let err: string | null = null;
    try {
      const r = await fetch(h.url, { method: "POST", redirect: "error", signal: AbortSignal.timeout(4000), headers: { "content-type": "application/json" }, body: payload });
      if (!r.ok) err = `answered ${r.status}`;
    } catch (e) {
      err = (e as Error).message.slice(0, 200);
    }
    await db.from("counterparty_hooks").update(err ? { last_error: `${new Date().toISOString()} ${err}` } : { last_ok_at: new Date().toISOString(), last_error: null }).eq("counterparty", h.counterparty);
  }));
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
      spec: "warrant/" + SPEC_VERSION,
      // Every key this issuer stands behind. "retired" keys sign nothing new; mandates they signed stay valid.
      keys: [{ kid: ISSUER_KEY.kid, alg: "EdDSA", public_key: b64url(ISSUER_KEY.publicKey), status: "current" }, ...RETIRED_KEYS.map((k) => ({ kid: k.kid, alg: "EdDSA", public_key: b64url(k.publicKey), status: "retired" }))],
      status_ttl: STATUS_TTL_S,
      sign_in: await signInOptions(),
      endpoints: { requests: `${PUBLIC_BASE}/requests`, mandates: `${PUBLIC_BASE}/mandates`, verify: `${PUBLIC_BASE}/verify`, agents: `${PUBLIC_BASE}/agents/{did}`, status: `${PUBLIC_BASE}/r/{id}`, ledger: `${PUBLIC_BASE}/l/{id}`, revocations: `${PUBLIC_BASE}/revocations`, revocation_hook: `${PUBLIC_BASE}/counterparties/hook`, usage: `${PUBLIC_BASE}/counterparties/usage`, ...(USAGE_PAGE ? { usage_page: USAGE_PAGE } : {}), confirm: `${PUBLIC_BASE}/confirm/{ref}`, counterparties: `${PUBLIC_BASE}/counterparties/{id}`, consent: `${CONSENT_BASE}/{request_id}` },
      principal_auth: "Authorization: Warrant-Principal <session token | root assertion token>",
      // origins: every page origin a principal's passkey signature may come from. dev_localhost: localhost is accepted too.
      webauthn: { rp_id: RP_ID, origin: WEBAUTHN_ORIGIN, allowed_origins: ALLOWED_ORIGINS, origins: [...new Set([WEBAUTHN_ORIGIN, ...ALLOWED_ORIGINS])], dev_localhost: await devMode(), alg: "ES256", note: "the consent page cannot be served from *.supabase.co (the relay forces text/plain); host it on an allowed origin" },
    });
  }
  if (method === "GET" && path === "/roots") {
    const { data } = await db.from("roots").select("*");
    const roots = await Promise.all((data ?? []).map(withBridgeKey));
    return json(200, { roots: roots.map((r) => ({ id: r.id, kid: r.kid, public_key: r.public_key, kind: r.kind, max_level: r.max_level, ...(r.oidc ? { bridged: true, provider: r.oidc.issuer } : {}) })) });
  }
  if (method === "GET" && path === "/health") {
    const { error, count } = await db.from("roots").select("id", { count: "exact", head: true });
    if (error) throw new HttpError(503, "unavailable", "the database cannot be reached");
    return json(200, { ok: true, issuer: ISSUER_DID, spec: "warrant/" + SPEC_VERSION, roots: count ?? 0, at: nowS() }, { "cache-control": "no-store" });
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
    const subject = "pw_demo_" + sub.toLowerCase().replace(/\s+/g, "_");
    const assertion = issueRootAssertion({ root: "demo-wallet", sub: subject, aud: ISSUER_DID, level: "high", iat: t, exp: t + SESSION_S }, demoKey);
    const session = await startSession("demo-wallet", subject, "high", sub);
    return json(200, { session, assertion, root: "demo-wallet", level: "high", expires_in: SESSION_S, note: "development root; anyone can type any name. Remove the demo-wallet root before real use." });
  }

  // --- sign-in through a bridged provider (OpenID Connect) ---
  if (method === "POST" && path === "/auth/oidc/start") {
    await rateLimit(req, "sign_in", 30);
    const b = await body<{ root?: string }>(req);
    const root = await trustedRoot(String(b.root ?? ""));
    if (!root?.oidc) throw new HttpError(404, "not_found", "no such sign-in provider");
    const page = await webauthnExpect(req);
    const nonce = randomB64();
    const { error } = await db.from("challenges").insert({ challenge: nonce, purpose: "oidc", principal_root: root.id, principal_sub: page.origin, expires_at: new Date(Date.now() + 10 * 60_000).toISOString() });
    if (error) throw new HttpError(500, "db", error.message);
    const ep = await discover(root.oidc.issuer).catch((e) => { throw new HttpError(502, (e as OidcError).code ?? "oidc_unreachable", (e as Error).message); });
    const u = new URL(ep.authorization_endpoint);
    // The id token comes back in the page's URL fragment, which never reaches a server or a log.
    for (const [k, v] of Object.entries({ response_type: "id_token", response_mode: "fragment", client_id: root.oidc.client_id, redirect_uri: `${page.origin}/auth`, scope: "openid email", nonce, prompt: "select_account" })) u.searchParams.set(k, v as string);
    return json(200, { root: root.id, authorization_url: u.toString(), note: "append &state=<your own random value> and compare it when the browser returns" });
  }
  if (method === "POST" && path === "/auth/oidc") {
    await rateLimit(req, "sign_in", 30);
    const b = await body<{ root?: string; id_token?: string }>(req);
    const root = await trustedRoot(String(b.root ?? ""));
    if (!root?.oidc) throw new HttpError(404, "not_found", "no such sign-in provider");
    const page = await webauthnExpect(req);
    let nonce = "";
    try { nonce = String(JSON.parse(new TextDecoder().decode(unb64url(String(b.id_token).split(".")[1]))).nonce ?? ""); } catch { /* refused below */ }
    // The nonce was handed out by this issuer for this provider and this page, and is good once.
    const { data: used } = nonce ? await db.from("challenges").delete().eq("challenge", nonce).eq("purpose", "oidc").eq("principal_root", root.id).select("principal_sub, expires_at") : { data: null };
    if (!used?.length || used[0].principal_sub !== page.origin || new Date(used[0].expires_at).getTime() < Date.now()) throw new HttpError(401, "bad_token", "this sign-in was not started here, or it has expired or been used");
    const claims = await verifyIdToken(String(b.id_token), root.oidc as OidcProvider, { nonce }).catch((e) => { throw new HttpError(e instanceof OidcError && e.code !== "bad_token" ? 502 : 401, (e as OidcError).code ?? "bad_token", (e as Error).message); });
    // A subject that means nothing outside this issuer: the provider's own identifier never appears in a mandate.
    const subject = "pw_" + b64url(sha256(new TextEncoder().encode(`${claims.iss}|${claims.sub}|${ISSUER_DID}`))).slice(0, 26);
    const display = (claims.email ?? claims.name ?? null)?.toString().slice(0, 120) ?? null;
    const session = await startSession(root.id, subject, root.max_level, display);
    return json(200, { session, root: root.id, sub: subject, level: root.max_level, display, expires_in: SESSION_S });
  }
  if (method === "POST" && path === "/session/end") {
    const p = await requirePrincipal(req);
    const b = await body<{ everywhere?: boolean }>(req).catch(() => ({} as any));
    const now = new Date().toISOString();
    let q = db.from("sessions").update({ ended_at: now }).is("ended_at", null);
    q = b.everywhere ? q.eq("principal_root", p.root).eq("principal_sub", p.sub) : q.eq("id", p.session ?? "");
    const { data, error } = await q.select("id");
    if (error) throw new HttpError(500, "db", error.message);
    return json(200, { ended: data?.length ?? 0 });
  }

  // --- principal: who am I, passkeys ---
  if (method === "GET" && path === "/me") {
    const p = await requirePrincipal(req);
    const w = await webauthnExpect(req);
    return json(200, { root: p.root, sub: p.sub, level: p.level, display: p.display ?? p.sub.replace(/^pw_demo_/, ""), issuer: ISSUER_DID, rp_id: w.rpId, passkeys: (await principalPasskeys(p)).filter((k) => k.rp_id === w.rpId) });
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
        user: { id: userId, name: p.display ?? `${p.sub}@${p.root}`, displayName: p.display ?? p.sub },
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
    const { error } = await db.from("agent_keys").upsert({ did: b.did, kid: b.kid, public_key: b.public_key, operator, verified_at: proof ? new Date().toISOString() : null, checked_at: proof ? new Date().toISOString() : null, verified_host: proof?.host ?? null });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { did: b.did, kid: b.kid, verified: !!proof, verified_host: proof?.host ?? null, ...(proof ? {} : { note: "unverified: publish this key at https://<did:web host>/.well-known/warrant-agent.json and register again" }) });
  }
  if (method === "GET" && seg[0] === "agents" && seg.length === 2) {
    const did = decodeURIComponent(seg[1]);
    await rateLimit(req, "keys", 1200);
    const data = await agentKeysFor(did);
    if (!data.length) throw new HttpError(404, "not_found", `no keys registered for ${did}`);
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
    const { error } = await db.from("counterparty_keys").upsert({ kid: b.kid, counterparty: b.id, public_key: b.public_key, verified_at: host ? new Date().toISOString() : null, checked_at: host ? new Date().toISOString() : null, verified_host: host });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { id: b.id, kid: b.kid, verified: !!host, verified_host: host });
  }
  if (method === "POST" && path === "/counterparties/hook") {
    await rateLimit(req, "counterparties", 30);
    const b = await body<{ id: string; kid: string; url: string | null; at: number; sig: string }>(req);
    const pk = await counterpartyKey(String(b.id), String(b.kid));
    if (!Number.isInteger(b.at) || Math.abs(nowS() - b.at) > 300) throw new HttpError(401, "stale", "at is more than five minutes off");
    if (!verifyJson(String(b.sig), { hook: b.url, id: b.id, at: b.at }, pk)) throw new HttpError(401, "bad_signature", "sig must cover {hook: <url>, id, at}");
    if (b.url === null) {
      await db.from("counterparty_hooks").delete().eq("counterparty", b.id);
      return json(200, { id: b.id, url: null });
    }
    let u: URL;
    try { u = new URL(String(b.url)); } catch { throw new HttpError(400, "malformed", "url"); }
    // Only a plain public https address: the issuer will post to it, so it must not be steerable at anything internal.
    const host = didWebHost("did:web:" + u.hostname);
    if (u.protocol !== "https:" || u.port || u.username || u.password || !host || String(b.url).length > 300) throw new HttpError(400, "malformed", "url must be https://<public host>/<path>, with no port or credentials");
    const own = b.id.startsWith("api:") ? b.id.slice(4).toLowerCase() : null;
    if (own && host !== own && !host.endsWith("." + own)) throw new HttpError(400, "malformed", `url must be on ${own} or one of its subdomains`);
    const { error } = await db.from("counterparty_hooks").upsert({ counterparty: b.id, url: u.toString(), kid: b.kid, last_error: null });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { id: b.id, url: u.toString() });
  }
  if (method === "POST" && path === "/counterparties/usage") {
    await rateLimit(req, "counterparties", 30);
    const b = await body<{ id: string; kid: string; at: number; sig: string; months?: number }>(req);
    const pk = await counterpartyKey(String(b.id), String(b.kid));
    if (!Number.isInteger(b.at) || Math.abs(nowS() - b.at) > 300) throw new HttpError(401, "stale", "at is more than five minutes off");
    if (!verifyJson(String(b.sig), { usage: b.id, at: b.at }, pk)) throw new HttpError(401, "bad_signature", "sig must cover {usage: <id>, at}");
    const n = Math.min(Math.max(Number.isInteger(b.months) ? b.months! : 3, 1), 24);
    const { data: rows, error } = await db.from("usage").select("month, recorded, allowed, confirmed, denied, hosted, dry_runs").eq("counterparty", b.id).order("month", { ascending: false }).limit(n);
    if (error) throw new HttpError(500, "db", error.message);
    const { data: plan } = await db.from("counterparty_plans").select("plan, included").eq("counterparty", b.id).maybeSingle();
    const included = plan?.included != null ? Number(plan.included) : FREE_ACTIONS;
    return json(200, {
      id: b.id, plan: plan?.plan ?? "preview", unit: "verified_action", included_per_month: included, billing: "none",
      months: (rows ?? []).map((r) => ({ month: String(r.month).slice(0, 7), verified_actions: Number(r.recorded), allowed: Number(r.allowed), confirmed: Number(r.confirmed), denied: Number(r.denied), hosted: Number(r.hosted), dry_runs: Number(r.dry_runs), over_allowance: Math.max(0, Number(r.recorded) - included) })),
    }, { "cache-control": "no-store" });
  }
  if (method === "GET" && seg[0] === "counterparties" && seg.length === 2) {
    await rateLimit(req, "keys", 1200);
    const id = decodeURIComponent(seg[1]);
    const { data: found } = await db.from("counterparty_keys").select("*").eq("counterparty", id);
    const data = await Promise.all((found ?? []).map((r) => fresh("counterparty_keys", r)));
    if (!data.length) throw new HttpError(404, "not_found", `no keys registered for ${id}`);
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
  // A person starts a mandate themselves instead of waiting to be asked. Nothing is issued here: this files the same
  // kind of request an agent would, which the person then reads back and signs on the consent page. The agent has
  // signed nothing, so the request is tied to the person who wrote it and only they can approve it. The agent collects
  // the finished mandate with GET /mandates/:id/token.
  if (method === "POST" && path === "/requests/own") {
    const p = await requirePrincipal(req);
    await rateLimit(req, "requests", 30);
    const b = await body<{ agent?: { did?: string }; draft?: any }>(req);
    const did = String(b.agent?.did ?? "");
    if (!/^did:web:[a-z0-9.-]{1,253}$/i.test(did)) throw new HttpError(400, "malformed", "agent.did must be did:web:<host>");
    // agentKeysFor leaves out unverified keys outside development mode, so a person can only name an agent that proved its domain.
    const keys = await agentKeysFor(did);
    if (!keys.length) throw new HttpError(404, "agent_unknown", `no agent is registered as ${did}`);
    const d = b.draft ?? {};
    const names = (v: unknown, max: number) => Array.isArray(v) && v.length > 0 && v.length <= max && v.every((x) => typeof x === "string" && /^[\x21-\x7e]{1,120}$/.test(x));
    if (!names(d.scope?.may, 40) || !names(d.scope?.counterparties, 40)) throw new HttpError(400, "malformed", "draft.scope.may and draft.scope.counterparties: 1 to 40 names each, no spaces");
    if (d.scope.may_not !== undefined && !(Array.isArray(d.scope.may_not) && d.scope.may_not.length === 0) && !names(d.scope.may_not, 40)) throw new HttpError(400, "malformed", "draft.scope.may_not");
    const L = d.limits ?? {};
    for (const k of ["total", "per_txn", "confirm_over"] as const) if (L[k] !== undefined && (!Number.isInteger(L[k]) || L[k] < 0)) throw new HttpError(400, "malformed", `draft.limits.${k} must be a whole number of minor units`);
    if ((L.total !== undefined || L.per_txn !== undefined) && !/^[A-Z]{3}$/.test(String(L.ccy ?? ""))) throw new HttpError(400, "malformed", "draft.limits.ccy must be a three-letter currency code when spend limits are set");
    if ((L.total === undefined) !== (L.per_txn === undefined)) throw new HttpError(400, "malformed", "set both draft.limits.total and per_txn, or neither");
    if (L.total !== undefined && L.per_txn > L.total) throw new HttpError(400, "malformed", "draft.limits.per_txn cannot exceed total");
    const max_depth = d.delegation?.max_depth ?? 0;
    if (!Number.isInteger(max_depth) || max_depth < 0 || max_depth > MAX_DEPTH) throw new HttpError(400, "malformed", "draft.delegation.max_depth");
    const t = nowS();
    if (d.exp !== undefined && (!Number.isInteger(d.exp) || d.exp <= t || d.exp > t + 90 * 86400)) throw new HttpError(400, "malformed", "draft.exp must be within 90 days from now");
    const purpose = typeof d.purpose === "string" ? d.purpose.trim().slice(0, 200) : "";
    const draft = {
      ...(purpose ? { purpose } : {}),
      scope: { may: d.scope.may, ...(d.scope.may_not?.length ? { may_not: d.scope.may_not } : {}), counterparties: d.scope.counterparties },
      limits: { ...(L.ccy ? { ccy: L.ccy } : {}), ...(L.total !== undefined ? { total: L.total, per_txn: L.per_txn } : {}), ...(L.confirm_over !== undefined ? { confirm_over: L.confirm_over } : {}) },
      delegation: { max_depth, attenuate: true },
      ...(d.exp !== undefined ? { exp: d.exp } : {}),
      agent: { did, verified: keys.every((k) => !!k.verified_at), verified_host: keys[0].verified_host ?? null, operator: keys[0].operator ?? null },
      started_by: { root: p.root, sub: p.sub },
    };
    const id = "req_" + ulid();
    const { error } = await db.from("requests").insert({ id, agent_did: did, draft });
    if (error) throw new HttpError(500, "db", error.message);
    return json(201, { request_id: id, consent_url: `${CONSENT_BASE}/${id}`, expires_in: 900 });
  }
  if (method === "GET" && seg[0] === "requests" && seg.length === 2) {
    const { data } = await db.from("requests").select("id, agent_did, draft, state, created_at, expires_at").eq("id", seg[1]).maybeSingle();
    if (!data) throw new HttpError(404, "not_found");
    // Who wrote a person-started request is not public; the page only needs to know that the agent did not ask.
    const own = !!data.draft?.started_by;
    if (own) { const { started_by: _s, ...rest } = data.draft; data.draft = rest; (data as any).started_by_principal = true; }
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
    if (r.draft?.started_by && (r.draft.started_by.root !== p.root || r.draft.started_by.sub !== p.sub)) throw new HttpError(403, "wrong_principal", "only the person who wrote this request can approve it");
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
    const asked = Math.min(b.exp ?? d.exp ?? t + 7 * 86400, d.exp ?? Infinity, t + 90 * 86400);
    const { assertion, exp } = await mandateAssertion(p, asked);
    const max_depth = Math.min(b.max_depth ?? d.delegation.max_depth, d.delegation.max_depth);
    const id = r.mandate_id ?? mandateId();
    const unsigned: Mandate = {
      typ: "warrant/mandate",
      ver: SPEC_VERSION,
      id,
      principal: { root: p.root, sub: p.sub, key: b.key, assertion },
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
    await rateLimit(req, "poll", 240);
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
  // The agent a mandate names collects its token by mandate id. This is how a mandate the person started reaches the
  // agent: the person passes on the id, which is not a secret, and only a key of the named agent gets the token.
  if (method === "GET" && seg[0] === "mandates" && seg.length === 3 && seg[2] === "token") {
    await rateLimit(req, "poll", 240);
    const h = /^(.+):(\d{9,11}):([A-Za-z0-9_-]+)$/.exec(req.headers.get("warrant-agent") ?? "");
    if (!h) throw new HttpError(401, "agent_required", "send Warrant-Agent: <kid>:<unix seconds>:<signature over {poll, at}>");
    const pollKey = await agentKey(h[1]);
    if (!pollKey) throw new HttpError(401, "agent_unknown", "register the agent key at POST /agents first");
    if (Math.abs(nowS() - Number(h[2])) > 300) throw new HttpError(401, "stale", "the poll signature is more than five minutes old");
    if (!verifyJson(h[3], { poll: seg[1], at: Number(h[2]) }, unb64url(pollKey.public_key))) throw new HttpError(401, "bad_signature", "sig must cover {poll, at}");
    const { data: m } = await db.from("mandates").select("id, agent_did, status, token").eq("id", seg[1]).maybeSingle();
    // The same answer whether the mandate is missing or names someone else, so ids cannot be probed.
    if (!m || m.agent_did !== pollKey.did) throw new HttpError(404, "not_found", "no mandate with that id names this agent");
    if (m.status === "revoked") throw new HttpError(409, "revoked", "this mandate was revoked");
    return json(200, { state: "approved", mandate_id: m.id, token: m.token }, { "cache-control": "no-store" });
  }

  // --- sub-mandates ---
  if (method === "POST" && path === "/mandates") {
    await rateLimit(req, "mandates", 120);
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
    if (!key.verified_at && !(await devMode())) throw new HttpError(403, "agent_unverified", `${hop.kid} is not published by its domain`);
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
    background(pushRevocation(row.root_id, data ?? []));
    return json(200, { revoked: data ?? [], by, at: nowS() });
  }

  // --- status & revocation list (public) ---
  if (method === "GET" && seg[0] === "r" && seg.length === 2) {
    await rateLimit(req, "status", 1200);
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
    if (chain.length > MAX_DEPTH + 1) throw new HttpError(400, "malformed", "chain too long");
    const agents = (await Promise.all([...new Set(chain.map((m) => m.agent?.did).filter((d) => typeof d === "string"))].map(agentKeysFor))).flat();
    const { data: rootRows } = await db.from("roots").select("*");
    const roots = await Promise.all((rootRows ?? []).map(withBridgeKey));
    const keyMap = new Map<string, Uint8Array>([[ISSUER_KEY.kid, ISSUER_KEY.publicKey], ...RETIRED_KEYS.map((k) => [k.kid, k.publicKey] as [string, Uint8Array])]);
    for (const a of agents) keyMap.set(a.kid, unb64url(a.public_key));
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
        { now: nowS(), keys: (kid) => keyMap.get(kid) ?? principalKeyBytes(kid), trustedRoots, issuerId: ISSUER_DID, confirmedHash, webauthn: await mandateOrigin(chain[0]) },
      );
      if (b.record === false) {
        if (b.auth) await meter(b.counterparty, verdict.decision, true, true); // only a signed caller is counted under its name
        return json(200, { verdict });
      }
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
        return json(200, { verdict, ledger: await appendRecord(rec, rootRow.root_id, true) });
      } catch (e) {
        if (e instanceof HttpError && e.code === "replayed") return json(200, { verdict: { ...verdict, decision: "deny", reason: "replayed" }, ledger: null, note: e.message });
        if (attempt < 4 && e instanceof HttpError && e.status === 409 && e.code !== "duplicate_ref") continue;
        throw e;
      }
    }
  }

  // --- ledger (counterparties) ---
  if (method === "POST" && seg[0] === "l" && seg.length === 2) {
    await rateLimit(req, "ledger", 600);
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
    const akeys = await agentKeysFor(acting.agent_did);
    const agentOk = akeys.some((k) => verifyRaw(rec.sig.agent, actionSigningInput(rec.action.hash, rec.counterparty), unb64url(k.public_key)));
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
    await rateLimit(req, "confirm", 600);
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
    const b = await body<{ reply: "allow" | "deny"; sig: unknown; credential_id?: string }>(req);
    if (b.reply !== "allow" && b.reply !== "deny") throw new HttpError(400, "malformed", "reply");
    const m = row.mandate as Mandate;
    const sig = asSignature(b.sig);
    // The answer is signed by the key on the mandate or, when that device is gone, by any passkey the principal holds
    // now. A new passkey can only be added by someone the identity root has just signed in, so losing a device costs
    // a fresh sign-in and a new passkey, not the mandate.
    let replyKid = m.principal.key;
    if (b.credential_id) {
      const held = (await principalPasskeys(p)).find((k) => k.credential_id === b.credential_id);
      if (!held) throw new HttpError(403, "unknown_passkey", "that passkey is not registered to you");
      replyKid = held.kid;
    }
    const keyInfo = publicKeyFromKid(replyKid);
    if (!sig || !keyInfo) throw new HttpError(400, "malformed", "sig");
    const signedBody = { confirm: c.ref, mandate: c.mandate_id, action_hash: c.action_hash, amount: c.amount, reply: b.reply };
    if (sig.alg !== keyInfo.alg || !verifySignatureEntry({ by: "principal", kid: replyKid, ...sig }, signedBody, keyInfo.publicKey, await webauthnExpect(req)))
      throw new HttpError(400, "bad_signature", "sig must cover " + canonicalize(signedBody) + (keyInfo.alg === "ES256" ? " (WebAuthn challenge = base64url(sha256 of that))" : ""));
    const replySigStored = typeof b.sig === "string" ? b.sig : JSON.stringify(sig);
    if (b.reply === "allow" && c.amount !== null) {
      // Record first: if the amount no longer fits the total, or the mandate was revoked meanwhile, the confirm stays unanswered.
      const { error: led } = await db.rpc("append_ledger", {
        p_ref: "led_" + ulid(), p_root_id: c.root_id, p_mandate_id: c.mandate_id,
        p_prev: await lastHash(c.root_id),
        p_hash: hashJson({ confirm: c.ref, reply: "allow", sig: replySigStored }), p_decision: "allow", p_reason: null, p_amount: c.amount, p_counterparty: c.counterparty,
        p_record: { kind: "confirm_reply", confirm: c.ref, ledger_ref: c.ledger_ref, reply: "allow", principal_kid: replyKid, principal_sig: replySigStored, at: Date.now() }, p_at: new Date().toISOString(), p_bump_spend: true,
      });
      if (led) {
        if (led.message.includes("over_limit")) throw new HttpError(409, "over_limit", "allowing this would take the mandate over its total");
        if (led.message.includes("not_active")) throw new HttpError(409, "revoked", "the mandate is no longer active");
        if (led.message.includes("prev_mismatch")) throw new HttpError(409, "retry", "another action was recorded at the same moment; answer again");
        throw new HttpError(500, "db", led.message);
      }
    }
    const { error } = await db.from("confirmations").update({ state: b.reply, reply_sig: replySigStored, reply_kid: replyKid, replied_at: new Date().toISOString() }).eq("ref", c.ref).eq("state", "pending");
    if (error) throw new HttpError(500, "db", error.message);
    return json(200, { ref: c.ref, state: b.reply });
  }

  throw new HttpError(404, "no_route", `${method} ${path}`);
}

Deno.serve(async (req) => {
  const url = new URL(req.url);
  // Strip the function prefix whether called as /functions/v1/warrant/... or behind a custom domain as /....
  const path = url.pathname.replace(/^\/functions\/v1\/warrant/, "").replace(/^\/warrant/, "") || "/";
  const ctx = { dbFailed: false };
  const down = () => json(503, { error: "unavailable", message: "the issuer cannot reach its database; nothing was decided. Try again shortly." }, { "retry-after": "30" });
  return inFlight.run(ctx, async () => {
    try {
      const res = await route(req, path);
      return ctx.dbFailed && res.status < 400 ? down() : res;
    } catch (e) {
      if (ctx.dbFailed) return down();
      if (e instanceof HttpError) return json(e.status, { error: e.code, message: e.message });
      console.error(e);
      return json(500, { error: "internal", message: (e as Error).message });
    }
  });
});
