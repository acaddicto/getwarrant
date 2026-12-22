import { publicKeyFromKid, unb64url, type SignedStatus } from "@getwarrant/core";

export interface IssuerDiscovery {
  issuer: string;
  spec: string;
  /** Every key the issuer stands behind: the current one and any it has retired but not disowned. */
  keys: { kid: string; alg: string; public_key: string; status?: "current" | "retired" }[];
  endpoints: Record<string, string>;
  /** Where a principal's passkey signature may have been made. */
  webauthn?: { rp_id: string; origin: string; origins?: string[]; dev_localhost?: boolean };
}

type Fetch = typeof fetch;

/**
 * Read-side client for a Warrant issuer: discovery, status (cached to ttl), agent keys (cached), revocation list.
 * Used by verifiers. No credentials involved.
 */
export class IssuerClient {
  readonly base: string;
  private disco?: { at: number; p: Promise<IssuerDiscovery> };
  private statusCache = new Map<string, { s: SignedStatus; until: number }>();
  private agentCache = new Map<string, { keys: Map<string, Uint8Array>; until: number }>();
  private fetchImpl: Fetch;

  constructor(base: string, opts: { fetch?: Fetch } = {}) {
    this.base = base.replace(/\/$/, "");
    this.fetchImpl = opts.fetch ?? fetch;
  }

  private async get<T>(path: string): Promise<T> {
    const res = await this.fetchImpl(this.base + path, { headers: { accept: "application/json" } });
    if (!res.ok) throw new Error(`${path} → ${res.status}`);
    return (await res.json()) as T;
  }

  /** The issuer's discovery document, re-read every five minutes so a rotated key is picked up. */
  discovery(fresh = false): Promise<IssuerDiscovery> {
    if (fresh || !this.disco || Date.now() - this.disco.at > 5 * 60_000) {
      const p = this.get<IssuerDiscovery>("/.well-known/warrant.json");
      this.disco = { at: Date.now(), p };
      p.catch(() => { if (this.disco?.p === p) this.disco = undefined; });
    }
    return this.disco.p;
  }

  async issuerId(): Promise<string> {
    return (await this.discovery()).issuer;
  }

  /** Signed status for the tree containing `anyIdInTree`. Cached until the issuer's ttl runs out. */
  async status(anyIdInTree: string): Promise<SignedStatus> {
    const hit = this.statusCache.get(anyIdInTree);
    if (hit && hit.until > Date.now()) return hit.s;
    const s = await this.get<SignedStatus>(`/r/${encodeURIComponent(anyIdInTree)}`);
    const until = Date.now() + Math.max(0, s.status.ttl - 5) * 1000;
    this.statusCache.set(anyIdInTree, { s, until });
    this.statusCache.set(s.status.id, { s, until });
    return s;
  }

  forgetStatus(id: string) {
    this.statusCache.delete(id);
  }

  /** Tell the issuer where to push revocations for this counterparty (or null to stop). `sig` covers {hook, id, at}. */
  async setRevocationHook(id: string, kid: string, url: string | null, at: number, sig: string): Promise<void> {
    const res = await this.fetchImpl(`${this.base}/counterparties/hook`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id, kid, url, at, sig }) });
    if (!res.ok) { const j = await res.json().catch(() => ({})); throw new Error(`revocation hook → ${res.status} ${j.error}: ${j.message ?? ""}`); }
  }

  /** A counterparty's own usage by month, newest first. `sig` covers {usage: id, at}. */
  async usage(id: string, kid: string, at: number, sig: string, months = 3): Promise<Usage> {
    const res = await this.fetchImpl(`${this.base}/counterparties/usage`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id, kid, at, sig, months }) });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`usage → ${res.status} ${j.error}: ${j.message ?? ""}`);
    return j as Usage;
  }

  async agentKeys(did: string): Promise<Map<string, Uint8Array>> {
    const hit = this.agentCache.get(did);
    if (hit && hit.until > Date.now()) return hit.keys;
    const r = await this.get<{ keys: { kid: string; public_key: string }[] }>(`/agents/${encodeURIComponent(did)}`).catch(() => ({ keys: [] }));
    const keys = new Map(r.keys.map((k) => [k.kid, unb64url(k.public_key)]));
    this.agentCache.set(did, { keys, until: Date.now() + 5 * 60_000 });
    return keys;
  }

  /** A KeyResolver over the issuer's own keys, the agents in `dids`, and self-describing principal keys (key:…, p256:…). */
  async resolver(dids: string[], needKids: string[] = []): Promise<(kid: string) => Uint8Array | undefined> {
    let d = await this.discovery();
    // An issuer key id this copy of the document does not list: the issuer may have rotated since it was read.
    if (needKids.some((kid) => kid.startsWith(d.issuer + "#") && !d.keys.some((k) => k.kid === kid))) d = await this.discovery(true);
    const map = new Map<string, Uint8Array>(d.keys.map((k) => [k.kid, unb64url(k.public_key)]));
    for (const did of new Set(dids)) for (const [kid, pk] of await this.agentKeys(did)) map.set(kid, pk);
    return (kid) => map.get(kid) ?? publicKeyFromKid(kid)?.publicKey;
  }

  async postLedger(rootId: string, record: unknown): Promise<{ ref: string; seq: number; hash: string; issuer_sig: string; confirm_ref?: string; poll?: string }> {
    const res = await this.fetchImpl(`${this.base}/l/${encodeURIComponent(rootId)}`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(record) });
    const j = await res.json();
    if (!res.ok) throw new Error(`ledger post → ${res.status} ${j.error}: ${j.message ?? ""}`);
    return j;
  }

  /** Register the key a counterparty signs ledger records with. Idempotent. */
  async registerCounterparty(id: string, kid: string, publicKey: string): Promise<{ id: string; kid: string; verified: boolean }> {
    const res = await this.fetchImpl(`${this.base}/counterparties`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id, kid, public_key: publicKey }) });
    const j = await res.json();
    if (!res.ok) throw new Error(`counterparty registration → ${res.status} ${j.error}: ${j.message ?? ""}`);
    return j;
  }

  /** Use up an allowed confirmation. Throws "→ 409 replayed" if it was already used. */
  async redeemConfirm(ref: string, kid: string, sig: string): Promise<void> {
    const res = await this.fetchImpl(`${this.base}/confirm/${encodeURIComponent(ref)}/redeem`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ kid, sig }) });
    if (!res.ok) { const j = await res.json().catch(() => ({})); throw new Error(`confirm redeem → ${res.status} ${j.error}: ${j.message ?? ""}`); }
  }

  async confirmState(ref: string): Promise<{ decision: "allow" | "confirm" | "deny"; state: string; action_hash?: string; amount?: number | null }> {
    return this.get(`/confirm/${encodeURIComponent(ref)}`);
  }
}

/** What the issuer has counted for a counterparty. The unit is a verified action: one ledger record it accepted. */
export interface Usage {
  id: string;
  plan: string;
  unit: "verified_action";
  included_per_month: number;
  billing: string;
  months: { month: string; verified_actions: number; allowed: number; confirmed: number; denied: number; hosted: number; dry_runs: number; over_allowance: number }[];
}
