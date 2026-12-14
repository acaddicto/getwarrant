// OpenID Connect id-token verification for bridged identity roots. No dependencies beyond WebCrypto, so the same
// file runs in the edge function and under Node for its tests (scripts/oidc.test.ts).

export interface OidcProvider {
  /** The provider's issuer identifier, exactly as it appears in the `iss` claim, e.g. https://accounts.google.com */
  issuer: string;
  client_id: string;
}

export interface OidcEndpoints {
  authorization_endpoint: string;
  jwks_uri: string;
}

export interface IdTokenClaims {
  iss: string;
  sub: string;
  aud: string | string[];
  exp: number;
  iat?: number;
  nonce?: string;
  azp?: string;
  email?: string;
  email_verified?: boolean | string;
  name?: string;
}

export class OidcError extends Error {
  constructor(public code: string, message: string) {
    super(message);
  }
}

type Fetch = typeof fetch;
const TTL_MS = 10 * 60_000;
const discoCache = new Map<string, { at: number; v: OidcEndpoints }>();
const jwksCache = new Map<string, { at: number; keys: JsonWebKey[] }>();

const unb64 = (s: string): Uint8Array => {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (s.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(b.length));
  for (let i = 0; i < b.length; i++) out[i] = b.charCodeAt(i);
  return out;
};
const text = (b: Uint8Array) => new TextDecoder().decode(b);

async function getJson(url: string, f: Fetch): Promise<any> {
  if (!url.startsWith("https://")) throw new OidcError("oidc_config", `${url} is not https`);
  let r: Response;
  try {
    r = await f(url, { redirect: "error", signal: AbortSignal.timeout(5000), headers: { accept: "application/json" } });
  } catch (e) {
    throw new OidcError("oidc_unreachable", `${url}: ${(e as Error).message}`);
  }
  if (!r.ok) throw new OidcError("oidc_unreachable", `${url} answered ${r.status}`);
  const body = await r.text();
  if (body.length > 262144) throw new OidcError("oidc_config", `${url} is too large`);
  try { return JSON.parse(body); } catch { throw new OidcError("oidc_config", `${url} is not JSON`); }
}

/** The provider's endpoints, from <issuer>/.well-known/openid-configuration. The document must name the same issuer. */
export async function discover(issuer: string, f: Fetch = fetch): Promise<OidcEndpoints> {
  const hit = discoCache.get(issuer);
  if (hit && Date.now() - hit.at < TTL_MS) return hit.v;
  const doc = await getJson(issuer.replace(/\/$/, "") + "/.well-known/openid-configuration", f);
  if (doc.issuer !== issuer) throw new OidcError("oidc_config", `discovery names issuer ${doc.issuer}, expected ${issuer}`);
  if (typeof doc.authorization_endpoint !== "string" || typeof doc.jwks_uri !== "string" || !doc.authorization_endpoint.startsWith("https://")) throw new OidcError("oidc_config", "discovery lacks authorization_endpoint or jwks_uri");
  const v = { authorization_endpoint: doc.authorization_endpoint, jwks_uri: doc.jwks_uri };
  discoCache.set(issuer, { at: Date.now(), v });
  return v;
}

async function jwks(uri: string, f: Fetch, fresh: boolean): Promise<JsonWebKey[]> {
  const hit = jwksCache.get(uri);
  if (!fresh && hit && Date.now() - hit.at < TTL_MS) return hit.keys;
  const doc = await getJson(uri, f);
  if (!Array.isArray(doc.keys)) throw new OidcError("oidc_config", "jwks has no keys");
  jwksCache.set(uri, { at: Date.now(), keys: doc.keys });
  return doc.keys;
}

const ALGS: Record<string, { import: RsaHashedImportParams | EcKeyImportParams; verify: AlgorithmIdentifier | EcdsaParams; kty: string }> = {
  RS256: { import: { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, verify: { name: "RSASSA-PKCS1-v1_5" }, kty: "RSA" },
  ES256: { import: { name: "ECDSA", namedCurve: "P-256" }, verify: { name: "ECDSA", hash: "SHA-256" }, kty: "EC" },
};

/**
 * Verify an id token: signature against the provider's published keys, then issuer, audience, expiry and nonce.
 * `nonce` is the value this issuer handed out for the sign-in; the caller makes sure it is used once.
 * Tokens for an unverified email address are refused.
 */
export async function verifyIdToken(token: string, provider: OidcProvider, opts: { nonce: string; now?: number; fetch?: Fetch; jwks_uri?: string }): Promise<IdTokenClaims> {
  const f = opts.fetch ?? fetch;
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const parts = typeof token === "string" ? token.split(".") : [];
  if (parts.length !== 3) throw new OidcError("bad_token", "not a signed JWT");
  let header: { alg?: string; kid?: string }, claims: IdTokenClaims;
  try {
    header = JSON.parse(text(unb64(parts[0])));
    claims = JSON.parse(text(unb64(parts[1])));
  } catch {
    throw new OidcError("bad_token", "undecodable JWT");
  }
  const alg = ALGS[header.alg ?? ""];
  if (!alg) throw new OidcError("bad_token", `alg ${header.alg} is not accepted`);
  const uri = opts.jwks_uri ?? (await discover(provider.issuer, f)).jwks_uri;
  const pick = (keys: JsonWebKey[]) => keys.filter((k: any) => k.kty === alg.kty && (k.use ?? "sig") === "sig" && (header.kid ? k.kid === header.kid : true));
  let candidates = pick(await jwks(uri, f, false));
  if (!candidates.length) candidates = pick(await jwks(uri, f, true)); // the provider rotated its keys
  if (!candidates.length) throw new OidcError("bad_token", "no provider key matches the token");
  const signed = new TextEncoder().encode(parts[0] + "." + parts[1]);
  const sig = unb64(parts[2]);
  let ok = false;
  for (const jwk of candidates) {
    try {
      const { alg: _a, key_ops: _o, use: _u, ...bare } = jwk as any;
      const key = await crypto.subtle.importKey("jwk", bare, alg.import, false, ["verify"]);
      if (await crypto.subtle.verify(alg.verify, key, sig, signed)) { ok = true; break; }
    } catch { /* try the next key */ }
  }
  if (!ok) throw new OidcError("bad_token", "signature does not verify");
  if (claims.iss !== provider.issuer) throw new OidcError("bad_token", `issued by ${claims.iss}, not ${provider.issuer}`);
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(provider.client_id)) throw new OidcError("bad_token", "token is for another application");
  if (aud.length > 1 && claims.azp !== provider.client_id) throw new OidcError("bad_token", "token has several audiences and azp is not this application");
  if (claims.azp !== undefined && claims.azp !== provider.client_id) throw new OidcError("bad_token", "azp is not this application");
  if (!Number.isFinite(claims.exp) || claims.exp + 60 < now) throw new OidcError("bad_token", "token expired");
  if (claims.iat !== undefined && claims.iat - 300 > now) throw new OidcError("bad_token", "token issued in the future");
  if (claims.iat !== undefined && now - claims.iat > 900) throw new OidcError("bad_token", "token is more than fifteen minutes old");
  if (typeof claims.nonce !== "string" || claims.nonce !== opts.nonce) throw new OidcError("bad_token", "nonce does not match this sign-in");
  if (typeof claims.sub !== "string" || !claims.sub) throw new OidcError("bad_token", "no subject");
  if (claims.email !== undefined && claims.email_verified !== true && claims.email_verified !== "true") throw new OidcError("bad_token", "the provider has not verified this email address");
  return claims;
}
