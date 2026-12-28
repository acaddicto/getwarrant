import {
  b64url,
  delegate,
  decodeMandate,
  encodeMandate,
  hashJson,
  signAction,
  signJson,
  type DelegateOptions,
  type KeyPair,
  type Limits,
  type Mandate,
  type Scope,
} from "@getwarrant/core";

export interface MandateRequest {
  purpose?: string;
  scope: Scope;
  limits: Limits;
  delegation: { max_depth: number; attenuate: true };
  nbf?: number;
  exp?: number;
}

type Fetch = typeof fetch;

/**
 * Agent side: register the agent's key with an issuer, ask a principal for a mandate, collect it, delegate,
 * and sign actions. One instance per (agent key, issuer).
 */
export class AgentClient {
  readonly base: string;
  readonly did: string;
  private fetchImpl: Fetch;
  constructor(private readonly key: KeyPair, issuerBase: string, opts: { fetch?: Fetch; runtime?: string; operator?: string } = {}) {
    this.base = issuerBase.replace(/\/$/, "");
    this.did = key.kid.split("#")[0];
    this.fetchImpl = opts.fetch ?? fetch;
    this.runtime = opts.runtime;
    this.operator = opts.operator;
  }
  private runtime?: string;
  private operator?: string;

  private async call<T>(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
    const res = await this.fetchImpl(this.base + path, { method, headers: { "content-type": "application/json", ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(`${method} ${path} → ${res.status} ${j.error ?? ""}: ${j.message ?? ""}`);
    return j as T;
  }

  /** Register (or re-register) this agent's public key. Idempotent. */
  register(): Promise<{ did: string; kid: string }> {
    return this.call("POST", "/agents", { did: this.did, kid: this.key.kid, public_key: b64url(this.key.publicKey), operator: this.operator });
  }

  /** Ask for a mandate. Returns the request id and the consent URL to hand to the principal. */
  requestMandate(draft: MandateRequest): Promise<{ request_id: string; consent_url: string; expires_in: number }> {
    const agent = { did: this.did, kid: this.key.kid, ...(this.runtime ? { runtime: this.runtime } : {}) };
    return this.call("POST", "/requests", { agent, draft, sig: signJson({ agent, draft }, this.key.secretKey) });
  }

  /** Poll until the principal decides. Resolves with the mandate, or null if declined/expired. */
  async awaitMandate(requestId: string, opts: { intervalMs?: number; timeoutMs?: number } = {}): Promise<{ mandate: Mandate; token: string } | null> {
    const deadline = Date.now() + (opts.timeoutMs ?? 15 * 60_000);
    while (Date.now() < deadline) {
      // The issuer hands the token only to the agent that asked: the poll is signed with the agent's key.
      const at = Math.floor(Date.now() / 1000);
      const proof = `${this.key.kid}:${at}:${signJson({ poll: requestId, at }, this.key.secretKey)}`;
      const r = await this.call<{ state: string; token?: string }>("GET", `/requests/${requestId}/token`, undefined, { "warrant-agent": proof });
      if (r.state === "approved" && r.token) return { mandate: decodeMandate(r.token), token: r.token };
      if (r.state === "declined" || r.state === "expired") return null;
      await new Promise((res) => setTimeout(res, opts.intervalMs ?? 1500));
    }
    return null;
  }

  /**
   * Collect a mandate by its id (wrt_...). Use this when the person wrote the mandate themselves and passed the id on:
   * the id is not a secret, and the issuer hands the token only to a key of the agent the mandate names.
   */
  async collectMandate(mandateId: string): Promise<{ mandate: Mandate; token: string }> {
    const at = Math.floor(Date.now() / 1000);
    const proof = `${this.key.kid}:${at}:${signJson({ poll: mandateId, at }, this.key.secretKey)}`;
    const r = await this.call<{ token: string }>("GET", `/mandates/${encodeURIComponent(mandateId)}/token`, undefined, { "warrant-agent": proof });
    return { mandate: decodeMandate(r.token), token: r.token };
  }

  /** Issue a sub-mandate under `parent` and register it with the issuer so counterparties can ledger it. */
  async delegate(parent: Mandate, child: DelegateOptions["child"], parentSpent = 0): Promise<{ mandate: Mandate; token: string }> {
    const sub = delegate(parent, { agentKey: this.key, child, parentSpent });
    const token = encodeMandate(sub);
    await this.call("POST", "/mandates", { token });
    return { mandate: sub, token };
  }

  /**
   * Headers for an HTTP action: the chain and a signature over the hash of `description` (what the counterparty will hash too)
   * and `counterparty`, the identifier of the service being called (as it appears in scope.counterparties, e.g. "iata:SQ").
   * The signature is only good at that counterparty.
   * A mandate records each signed action once, so to repeat an identical action put something that differs in the
   * description (an idempotency key); a second use of the same signature is refused as `replayed`.
   */
  headers(chain: (Mandate | string)[], description: unknown, counterparty: string): Record<string, string> {
    const hash = hashJson(description);
    const { kid, sig } = signAction(hash, this.key, counterparty);
    return { "warrant-mandate": chain.map((c) => (typeof c === "string" ? c : encodeMandate(c))).join(","), "warrant-action-signature": `${kid}:${sig}` };
  }

  /** Sign an arbitrary action hash for one counterparty. */
  sign(hash: string, counterparty: string): { kid: string; sig: string } {
    return signAction(hash, this.key, counterparty);
  }

  /** Resign authority: revoke a mandate this agent holds or issued (cascades). */
  revoke(mandateId: string, reason?: string): Promise<{ revoked: string[] }> {
    return this.call("POST", `/mandates/${mandateId}/revoke`, { reason, agent: { kid: this.key.kid, sig: signJson({ revoke: mandateId }, this.key.secretKey) } });
  }
}
