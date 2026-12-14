// Offline test of the id-token check used for bridged sign-in providers: npm run test:oidc
// A throwaway provider is made up in memory (key pair, discovery document, key set) and tokens are signed with it.
import assert from "node:assert/strict";
import { discover, verifyIdToken } from "../supabase/functions/warrant/oidc.ts";

const b64 = (b: Uint8Array | string) => Buffer.from(b).toString("base64url");
const ISS = "https://login.example", CLIENT = "client-123", NOW = 1_800_000_000;

async function provider(alg: "RS256" | "ES256", kid: string) {
  const params = alg === "RS256" ? { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" } : { name: "ECDSA", namedCurve: "P-256" };
  const pair = (await crypto.subtle.generateKey(params as any, true, ["sign", "verify"])) as CryptoKeyPair;
  const jwk = { ...(await crypto.subtle.exportKey("jwk", pair.publicKey)), kid, use: "sig", alg };
  const sign = async (claims: object, header: object = {}) => {
    const head = b64(JSON.stringify({ alg, kid, typ: "JWT", ...header })) + "." + b64(JSON.stringify(claims));
    const sig = await crypto.subtle.sign(alg === "RS256" ? "RSASSA-PKCS1-v1_5" : { name: "ECDSA", hash: "SHA-256" }, pair.privateKey, new TextEncoder().encode(head));
    return head + "." + b64(new Uint8Array(sig));
  };
  return { jwk, sign };
}

const rsa = await provider("RS256", "r1"), ec = await provider("ES256", "e1"), stranger = await provider("RS256", "r1");
let keys: object[] = [rsa.jwk, ec.jwk], fetched = 0;
const fake = (async (url: string | URL) => {
  fetched++;
  const u = String(url);
  if (u === ISS + "/.well-known/openid-configuration") return Response.json({ issuer: ISS, authorization_endpoint: ISS + "/authorize", jwks_uri: ISS + "/keys" });
  if (u === ISS + "/keys") return Response.json({ keys });
  if (u === "https://liar.example/.well-known/openid-configuration") return Response.json({ issuer: ISS, authorization_endpoint: ISS + "/authorize", jwks_uri: ISS + "/keys" });
  return new Response("no", { status: 404 });
}) as typeof fetch;

const good = { iss: ISS, sub: "user-1", aud: CLIENT, exp: NOW + 300, iat: NOW - 5, nonce: "n1", email: "a@example.com", email_verified: true };
const check = (token: string, nonce = "n1") => verifyIdToken(token, { issuer: ISS, client_id: CLIENT }, { nonce, now: NOW, fetch: fake });
const refused = async (token: string, why: RegExp, nonce?: string) => assert.rejects(check(token, nonce), (e: Error) => (assert.match(e.message, why), true));

assert.equal((await discover(ISS, fake)).authorization_endpoint, ISS + "/authorize");
await assert.rejects(discover("https://liar.example", fake), /names issuer/);
await assert.rejects(discover("http://login.example", fake), /not https/);

assert.equal((await check(await rsa.sign(good))).sub, "user-1");
assert.equal((await check(await ec.sign(good))).email, "a@example.com");
assert.equal((await check(await rsa.sign({ ...good, aud: [CLIENT], azp: CLIENT }))).sub, "user-1");

await refused(await stranger.sign(good), /signature does not verify/);
await refused(await rsa.sign({ ...good, iss: "https://evil.example" }), /issued by/);
await refused(await rsa.sign({ ...good, aud: "someone-else" }), /another application/);
await refused(await rsa.sign({ ...good, aud: [CLIENT, "other"] }), /several audiences/);
await refused(await rsa.sign({ ...good, azp: "other" }), /azp/);
await refused(await rsa.sign({ ...good, exp: NOW - 120 }), /expired/);
await refused(await rsa.sign({ ...good, iat: NOW - 3600 }), /fifteen minutes/);
await refused(await rsa.sign(good), /nonce/, "another-nonce");
await refused(await rsa.sign({ ...good, nonce: undefined }), /nonce/);
await refused(await rsa.sign({ ...good, email_verified: false }), /not verified/);
await refused(await rsa.sign(good, { alg: "none" }), /not accepted/);
await refused(await rsa.sign(good, { alg: "HS256" }), /not accepted/);
await refused("abc.def", /not a signed JWT/);
const t = (await rsa.sign(good)).split(".");
await refused([t[0], b64(JSON.stringify({ ...good, sub: "user-2" })), t[2]].join("."), /signature does not verify/);

// The provider rotates its keys: a token under a key id not seen before makes the key set be read again.
const next = await provider("RS256", "r2");
await refused(await next.sign(good), /no provider key/);
keys = [next.jwk];
const before = fetched;
assert.equal((await check(await next.sign(good))).sub, "user-1");
assert.ok(fetched > before, "the key set was read again");

console.log("oidc: all checks passed");
