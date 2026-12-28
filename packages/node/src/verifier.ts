import {
  b64url,
  buildRecord,
  decodeMandate,
  signJson,
  unb64url,
  recordHash,
  signRecordAsVerifier,
  verifyAction,
  type Action,
  type AssuranceLevel,
  type KeyPair,
  type LedgerRecord,
  type Mandate,
  type Verdict,
} from "@getwarrant/core";
import { verifyJson } from "@getwarrant/core";
import { IssuerClient } from "./issuer-client.js";
import type { Usage } from "./issuer-client.js";

export interface VerifierOptions {
  /** Issuer base URL, e.g. https://api.getwarrant.dev or the Supabase function URL. */
  issuer: string | IssuerClient;
  /** This counterparty's identifier as agents will name it in scope.counterparties, e.g. "iata:SQ" or "api:booking.com". */
  counterparty: string;
  /** Key this counterparty signs ledger records with. */
  key: KeyPair;
  /** Identity roots this counterparty accepts: root id → raw Ed25519 public key. */
  trustedRoots: Record<string, Uint8Array>;
  /** Minimum assurance per action. Default: any spend needs "substantial". */
  minLevel?: (action: Action) => AssuranceLevel;
  /** Extra key resolution (e.g. principal keys known out of band). Consulted after the issuer's keys. */
  keys?: (kid: string) => Uint8Array | undefined;
  /**
   * A public https address of this service that the issuer may post revocations to, so a revoked mandate stops being
   * honoured at once and not when the cached status runs out. Mount `warrantExpress(verifier).revocations` (or call
   * `acceptRevocation`) there.
   */
  revocationHook?: string;
  /** Post a ledger record for every decision (default true). */
  ledger?: boolean;
  /** Clock, injectable for tests. Unix seconds. */
  now?: () => number;
}

export interface CheckResult {
  verdict: Verdict;
  chain: Mandate[];
  /** The record posted to the issuer, with the issuer's hash and (for confirm) the confirm ref. */
  ledger?: { ref: string; seq: number; hash: string; confirm_ref?: string; poll?: string };
}

const REFUSALS: Record<string, string> = {
  replayed: "this signed action, or its confirmation, has already been used",
  over_limit: "another action was recorded first and the total would be exceeded",
  revoked: "the mandate stopped being active a moment ago",
};
/** The issuer refused to record an allow: the verdict becomes a deny, with a failed check that says why. */
function refused(verdict: Verdict, reason: NonNullable<Verdict["reason"]>): Verdict {
  const step = (reason === "revoked" ? 3 : reason === "over_limit" ? 6 : 1) as Verdict["checks"][number]["step"];
  return { ...verdict, decision: "deny", reason, checks: [...verdict.checks, { step, name: "Issuer record", ok: false, detail: REFUSALS[reason] ?? reason, reason } as Verdict["checks"][number]] };
}

/** Parses "Warrant-Mandate" header value: one or more wrt.* tokens, comma or space separated, hop 1 first. */
export function parseChainHeader(value: string | undefined | null): Mandate[] {
  if (!value) return [];
  return value
    .split(/[,\s]+/)
    .filter(Boolean)
    .map((t) => decodeMandate(t));
}

/** Parses "Warrant-Action-Signature": "<kid>:<base64url sig>". */
export function parseActionSignature(value: string | undefined | null): { kid: string; sig: string } | null {
  if (!value) return null;
  const i = value.lastIndexOf(":");
  if (i < 0) return null;
  return { kid: value.slice(0, i).trim(), sig: value.slice(i + 1).trim() };
}

/**
 * The counterparty's verifier. Holds the issuer client, trusted roots and this counterparty's signing key;
 * `check()` runs the seven checks, posts the ledger record and hands back the verdict.
 */
export class Verifier {
  readonly issuer: IssuerClient;
  readonly counterparty: string;
  private readonly prevByRoot = new Map<string, string | null>();
  constructor(private readonly opts: VerifierOptions) {
    this.issuer = typeof opts.issuer === "string" ? new IssuerClient(opts.issuer) : opts.issuer;
    this.counterparty = opts.counterparty;
  }

  private registered?: Promise<unknown>;
  /** Register this counterparty's signing key with the issuer, which only accepts ledger records signed by a registered key. Runs once. */
  register(): Promise<unknown> {
    return (this.registered ??= this.issuer.registerCounterparty(this.counterparty, this.opts.key.kid, b64url(this.opts.key.publicKey)).then(async (r) => {
      if (this.opts.revocationHook) {
        const at = Math.floor(Date.now() / 1000);
        await this.issuer.setRevocationHook(this.counterparty, this.opts.key.kid, this.opts.revocationHook, at, signJson({ hook: this.opts.revocationHook, id: this.counterparty, at }, this.opts.key.secretKey));
      }
      return r;
    }).catch((e) => { this.registered = undefined; throw e; }));
  }

  /** What the issuer has counted for this counterparty, by month, newest first. The unit is a verified action. */
  async usage(months = 3): Promise<Usage> {
    await this.register();
    const at = Math.floor(Date.now() / 1000);
    return this.issuer.usage(this.counterparty, this.opts.key.kid, at, signJson({ usage: this.counterparty, at }, this.opts.key.secretKey), months);
  }

  /**
   * A link that opens this counterparty's usage in a browser. It carries a signed, read-only request in the part of
   * the address after #, which browsers never send to a server. The issuer accepts it for five minutes, and anyone
   * who has the link in that time can read the same numbers, so treat it like a short-lived password.
   */
  async usageLink(): Promise<string> {
    await this.register();
    const page = (await this.issuer.discovery()).endpoints.usage_page;
    if (!page) throw new Error("this issuer does not publish a usage page");
    const at = Math.floor(Date.now() / 1000);
    const pass = { id: this.counterparty, kid: this.opts.key.kid, at, sig: signJson({ usage: this.counterparty, at }, this.opts.key.secretKey) };
    return `${page}#${b64url(new TextEncoder().encode(JSON.stringify(pass)))}`;
  }

  /**
   * Take a revocation the issuer pushed: { typ: "warrant/revocation", issuer, root, revoked: [ids], at, sig: { kid, value } }.
   * If it is signed by the issuer and recent, the cached status of that tree is dropped, so the very next check asks
   * the issuer and is refused. Returns false for anything not signed by the issuer; a forged push can therefore do
   * no more than cause one extra status read.
   */
  async acceptRevocation(body: unknown): Promise<boolean> {
    const b = body as { typ?: string; issuer?: string; root?: string; revoked?: unknown; at?: number; sig?: { kid?: string; value?: string } };
    if (!b || b.typ !== "warrant/revocation" || typeof b.root !== "string" || !Array.isArray(b.revoked) || typeof b.sig?.kid !== "string" || typeof b.sig.value !== "string") return false;
    if (b.issuer !== (await this.issuer.issuerId()) || typeof b.at !== "number" || Math.abs(Date.now() / 1000 - b.at) > 600) return false;
    const pk = (await this.issuer.resolver([], [b.sig.kid]))(b.sig.kid);
    const { sig, ...signed } = b;
    if (!pk || !b.sig.kid.startsWith(b.issuer + "#") || !verifyJson(sig!.value!, signed, pk)) return false;
    for (const id of [b.root, ...b.revoked]) if (typeof id === "string") this.issuer.forgetStatus(id);
    return true;
  }

  /**
   * Which page a passkey-signed mandate must have been signed on. The issuer publishes the origins of its consent
   * page; a signature made anywhere else is given expectations it cannot meet, so check 1 fails.
   */
  private async webauthnExpect(root: Mandate): Promise<{ origin?: string; rpId?: string } | undefined> {
    const w = root.sig[0]?.webauthn;
    const pub = (await this.issuer.discovery()).webauthn;
    if (!w || !pub) return undefined;
    let origin = "";
    try { origin = String(JSON.parse(new TextDecoder().decode(unb64url(w.clientDataJSON))).origin); } catch { /* falls through to the issuer's own origin */ }
    let host = "";
    try { host = new URL(origin).hostname; } catch { /* not a URL */ }
    const ok = (pub.origins ?? [pub.origin]).includes(origin) || (pub.dev_localhost === true && (host === "localhost" || host === "127.0.0.1"));
    return ok ? { origin, rpId: host } : { origin: pub.origin, rpId: pub.rp_id };
  }

  /**
   * Run the seven checks for `action` under `chain`. Pass `confirmRef` when the agent is retrying an action the
   * principal has since confirmed: if the issuer reports that confirm as allowed for this exact action hash, the
   * verdict is allow and no new ledger record is written (the principal's reply already is one).
   */
  async check(chain: Mandate[], action: Action, confirmRef?: string): Promise<CheckResult> {
    if (!chain.length) {
      const v: Verdict = { decision: "deny", reason: "malformed", checks: [], mandate: "", root: "", hop: 0, ttl: 0 };
      return { verdict: v, chain };
    }
    const root = chain[0];
    const dids = chain.map((m) => m.agent.did);
    let issuerKeys = await this.issuer.resolver(dids, [root.sig[1]?.kid ?? ""]);
    const keys = (kid: string) => issuerKeys(kid) ?? this.opts.keys?.(kid);
    let confirmedHash: string | undefined;
    if (confirmRef) {
      const c = await this.issuer.confirmState(confirmRef).catch(() => null);
      if (c?.decision === "allow" && c.action_hash === action.hash) confirmedHash = action.hash;
      this.issuer.forgetStatus(root.id); // the reply changed spend; use a fresh status
    }
    const status = await this.issuer.status(root.id);
    if (!issuerKeys(status.kid)) issuerKeys = await this.issuer.resolver(dids, [status.kid]); // signed by a key newer than our copy of the issuer's keys
    const verdict = verifyAction(
      { chain, action, status },
      {
        now: (this.opts.now ?? (() => Math.floor(Date.now() / 1000)))(),
        keys,
        trustedRoots: Object.fromEntries(Object.entries(this.opts.trustedRoots).map(([id, pk]) => [id, { publicKey: pk }])),
        issuerId: await this.issuer.issuerId(),
        minLevel: this.opts.minLevel,
        confirmedHash,
        webauthn: await this.webauthnExpect(root),
      },
    );
    if (confirmedHash && verdict.decision === "allow") {
      // A confirmation is good for one action: the issuer marks it used, and refuses a second use.
      await this.register();
      try {
        await this.issuer.redeemConfirm(confirmRef!, this.opts.key.kid, signJson({ redeem: confirmRef }, this.opts.key.secretKey));
      } catch (e) {
        if (/→ 409 replayed/.test(String(e))) return { verdict: refused(verdict, "replayed"), chain };
        throw e;
      }
      return { verdict, chain, ledger: { ref: confirmRef!, seq: -1, hash: "", confirm_ref: confirmRef } };
    }
    if (this.opts.ledger === false || ["malformed", "bad_chain", "bad_signature"].includes(verdict.reason ?? "")) return { verdict, chain };

    await this.register();
    // prev = hash of the last record this verifier knows for the tree; on mismatch the issuer tells us the real head.
    const rec: LedgerRecord = signRecordAsVerifier(
      buildRecord({ verdict, chain, action, status, counterparty: this.opts.counterparty, prev: this.prevByRoot.get(root.id) ?? null }),
      this.opts.key,
    );
    // The issuer has the last word on an allow: it records under a lock on the tree, so if another counterparty's
    // action filled the total first, or the mandate was revoked a moment ago, it refuses the record and this is a deny.
    let posted, attempt: LedgerRecord = rec;
    for (let i = 0; ; i++) {
      try {
        posted = await this.issuer.postLedger(root.id, attempt);
        break;
      } catch (e) {
        const msg = String(e);
        const hit = /→ 409 (over_limit|revoked|replayed)/.exec(msg);
        if (hit) {
          this.issuer.forgetStatus(root.id);
          return { verdict: refused(verdict, hit[1] as NonNullable<Verdict["reason"]>), chain };
        }
        const m = /expected prev (\S+)/.exec(msg);
        if (!m || i >= 3) throw e;
        attempt = signRecordAsVerifier({ ...rec, prev: m[1] === "null" ? null : m[1] }, this.opts.key);
      }
    }
    this.prevByRoot.set(root.id, posted.hash);
    if (verdict.decision === "allow" && action.amount) this.issuer.forgetStatus(root.id); // spend changed
    return { verdict, chain, ledger: { ref: posted.ref, seq: posted.seq, hash: posted.hash, confirm_ref: posted.confirm_ref, poll: posted.poll } };
  }

  /** Poll a confirm until the principal answers or it expires. Resolves to "allow" or "deny". */
  async awaitConfirm(ref: string, opts: { intervalMs?: number; timeoutMs?: number } = {}): Promise<"allow" | "deny"> {
    const deadline = Date.now() + (opts.timeoutMs ?? 15 * 60_000);
    while (Date.now() < deadline) {
      const c = await this.issuer.confirmState(ref);
      if (c.decision !== "confirm") return c.decision;
      await new Promise((r) => setTimeout(r, opts.intervalMs ?? 2000));
    }
    return "deny";
  }

  /** Verifier-side hash of a record, for callers that keep their own copy of the chain. */
  static hash(record: LedgerRecord): string {
    return recordHash(record);
  }
}
