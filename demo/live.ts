/**
 * Hands-on walk-through: the agents are scripted, the principal is you.
 *
 *   npm run live
 *
 * Starts the airline (:4010) and the hotel (:4020), then has Tripwise ask for a mandate and opens the consent page
 * at https://getwarrant.dev in your browser (LIVE_SITE=http://localhost:8788 serves this checkout's copy instead). You sign in with the demo wallet, create a passkey, adjust the terms
 * and approve. The agents then act under what you signed; when an action trips your confirm threshold the confirm
 * page opens and waits for your passkey, and at the end you revoke from the dashboard. Everything runs against the
 * live issuer.
 *
 * LIVE_NO_OPEN=1 prints the links instead of opening them; LIVE_NO_PAUSE=1 skips the "press Enter" stops.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync } from "node:fs";
import { createInterface } from "node:readline/promises";
import type { Mandate } from "@getwarrant/core";
import { AgentClient } from "@getwarrant/node";
import { AIRLINE_PORT, HOTEL_PORT, ISSUER, keys } from "./config.ts";

const SITE_PORT = 8788;
// The consent site: the hosted one by default. LIVE_SITE=http://localhost:8788 serves this checkout's copy instead.
const site = (process.env.LIVE_SITE ?? "https://getwarrant.dev").replace(/\/$/, ""), localSite = new URL(site).hostname === "localhost";
const airline = `http://127.0.0.1:${AIRLINE_PORT}`, hotel = `http://127.0.0.1:${HOTEL_PORT}`;
const python = existsSync(".venv/bin/python") ? ".venv/bin/python" : "python3";
const usd = (minor: number) => "$" + (minor / 100).toFixed(2).replace(/\.00$/, "");
const say = (who: string, msg: string) => console.log(`${who.padEnd(9)} ${msg}`);
const now = () => Math.floor(Date.now() / 1000);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const rl = createInterface({ input: process.stdin, output: process.stdout });
const pause = async (what: string) => { console.log(); if (!process.env.LIVE_NO_PAUSE) await rl.question(`▸ Press Enter: ${what} `); else console.log(`▸ ${what}`); };
const show = (label: string, url: string) => { console.log(`\n   ${label}\n   ${url}\n`); if (!process.env.LIVE_NO_OPEN) spawn("open", [url], { stdio: "ignore" }).on("error", () => {}); };

// --- services ------------------------------------------------------------------------
const procs: ChildProcess[] = [];
const isUp = async (url: string) => { try { return (await fetch(url)).ok; } catch { return false; } };
async function ensure(name: string, url: string, cmd: string, args: string[]) {
  if (await isUp(url)) return say("setup", `${name} already running`);
  procs.push(spawn(cmd, args, { stdio: ["ignore", "ignore", "inherit"] }));
  for (let i = 0; i < 120; i++) { if (await isUp(url)) return say("setup", `${name} started`); await sleep(500); }
  throw new Error(`${name} did not start: ${url}`);
}
const stop = () => { procs.forEach((p) => p.kill()); rl.close(); };
process.on("SIGINT", () => { stop(); process.exit(130); });

// --- one attempt at a counterparty, including the confirm round-trip -------------------
type Body = Record<string, unknown>;
async function attempt(who: string, agent: AgentClient, tokens: string[], url: string, body: Body, what: string): Promise<boolean> {
  const counterparty = url.startsWith(airline) ? "iata:SQ" : "api:booking.com"; // the agent signs each action for the service it calls
  const post = async (extra: Record<string, string> = {}) => {
    const r = await fetch(url, { method: "POST", headers: { "content-type": "application/json", ...extra, ...agent.headers(tokens, body, counterparty) }, body: JSON.stringify(body) });
    const j: any = await r.json();
    return { status: r.status, ok: r.ok, j, err: j.detail?.error ?? j.error, msg: j.detail?.message ?? j.message ?? "", ref: j.detail?.confirm_ref ?? j.confirm_ref };
  };
  let r = await post();
  if (r.status === 202 && r.ref) {
    say(who, `${what} → 202 confirm: the counterparty is holding it until you answer`);
    show("Answer in your browser (sign in with the same name you approved with):", `${site}/confirm/${r.ref}`);
    let state = "pending";
    for (let i = 0; i < 450 && state === "pending"; i++) { await sleep(2000); state = (await (await fetch(`${ISSUER}/confirm/${r.ref}`)).json()).state; }
    say("you", state === "allow" ? "allowed it, signed with your passkey" : `did not allow it (${state})`);
    if (state !== "allow") return false;
    r = await post({ "warrant-confirm": r.ref });
    what = "same request again, carrying your confirmation";
  }
  const detail = r.ok ? Object.entries(r.j).filter(([k]) => ["pnr", "held", "hop", "ledger"].includes(k)).map(([k, v]) => `${k} ${v}`).join(" · ") : `${r.err}${r.msg ? ": " + r.msg : ""}`;
  say(who, `${what} → ${r.status} ${r.ok ? "allowed" : "refused"} · ${detail}`);
  return r.ok;
}

// --- the walk-through ----------------------------------------------------------------
try {
  if (localSite) await ensure("consent site :8788", `${site}/`, "npx", ["-y", "wrangler@4", "pages", "dev", "../packages/issuer/web", "--port", String(SITE_PORT), "--ip", "127.0.0.1"]);
  await ensure("airline :4010", `${airline}/flights`, "npx", ["tsx", "airline.ts"]);
  await ensure("hotel :4020", `${hotel}/rooms`, python, ["-m", "uvicorn", "hotel:app", "--port", String(HOTEL_PORT), "--log-level", "warning"]);
  if (!(await isUp(`${ISSUER}/.well-known/warrant.json`))) throw new Error(`issuer not reachable at ${ISSUER} (a free Supabase project pauses after a week idle; restore it)`);
  say("setup", `issuer reachable at ${new URL(ISSUER).host}`);

  const tripwise = new AgentClient(keys.tripwise, ISSUER, { operator: "Tripwise Inc.", runtime: "attest:2026.11.1" });
  const farescout = new AgentClient(keys.farescout, ISSUER, { operator: "FareScout" });
  await tripwise.register(); await farescout.register();

  const req = await tripwise.requestMandate({
    purpose: "Book your Singapore trip, 14–18 Nov",
    scope: { may: ["travel:search", "travel:book_flight", "travel:book_hotel", "travel:cancel_own_booking"], may_not: ["payments:change_method", "travel:book_for_others", "identity:share_documents"], counterparties: ["iata:*", "api:booking.com", "api:expedia.com"] },
    limits: { ccy: "USD", total: 150000, per_txn: 60000, confirm_over: 50000, confirm_on: ["travel:cancel_own_booking"] },
    delegation: { max_depth: 2, attenuate: true },
    nbf: now(), exp: now() + 7 * 86400,
  });
  say("tripwise", "asked for a mandate: $1,500 total, $600 per booking, ask first above $500");
  show("Review it in your browser. Sign in with the demo wallet, create a passkey, change the limits if you like, approve:", `${site}/consent/${req.request_id}`);
  say("tripwise", "waiting for your answer (the request expires in 15 minutes)…");
  const got = await tripwise.awaitMandate(req.request_id);
  if (!got) { say("you", "declined, or the request expired. Tripwise holds no authority; nothing else can happen."); process.exitCode = 0; throw null; }
  const m: Mandate = got.mandate, L = m.limits as Required<Mandate["limits"]>;
  say("you", `approved ${m.id}: ${usd(L.total)} total, ${usd(L.per_txn)} per booking, ask first above ${usd(L.confirm_over)}`);
  say("tripwise", `holds the mandate, signed by your ${m.sig[0].alg === "ES256" ? "passkey" : "key"} and co-signed by the issuer`);

  await pause("Tripwise hands flight booking to a sub-agent, FareScout, with narrower authority.");
  const sub = await tripwise.delegate(m, {
    agent: { did: farescout.did },
    scope: { may: ["travel:book_flight"], may_not: m.scope.may_not, counterparties: ["iata:*"] },
    limits: { ccy: L.ccy, total: Math.min(L.total, 60000), per_txn: Math.min(L.per_txn, 60000), confirm_over: L.confirm_over, confirm_on: L.confirm_on },
  });
  say("tripwise", `delegated to FareScout → ${sub.mandate.id} (flights only, at most ${usd(Math.min(L.per_txn, 60000))})`);

  const flight = (await (await fetch(`${airline}/flights`)).json()).flights[0];
  await pause(`FareScout books flight ${flight.no} for ${usd(flight.fare)} at the airline (verifies locally).`);
  await attempt("farescout", farescout, [got.token, sub.token], `${airline}/book`, { flight: flight.no, amount: flight.fare, ccy: "USD" }, `book ${flight.no} ${usd(flight.fare)}`);

  await pause("FareScout oversteps: it tries to hold a hotel, which its sub-mandate does not cover.");
  await attempt("farescout", farescout, [got.token, sub.token], `${hotel}/hold`, { hotel: "Hotel G Singapore", amount: 38000, ccy: "USD" }, "hold Hotel G $380");

  await pause("Tripwise holds a $540 hotel itself (hotel uses the issuer's hosted verifier).");
  await attempt("tripwise", tripwise, [got.token], `${hotel}/hold`, { hotel: "Hotel Jen Orchardgateway", amount: 54000, ccy: "USD" }, "hold Hotel Jen $540");

  await pause("Someone replays the stolen tokens without the agent's key.");
  const body = { flight: flight.no, amount: flight.fare, ccy: "USD" };
  const forged = await fetch(`${airline}/book`, { method: "POST", headers: { "content-type": "application/json", "warrant-mandate": got.token + "," + sub.token, "warrant-action-signature": "did:web:farescout.ai#k1:AAAA" }, body: JSON.stringify(body) });
  say("attacker", `replay with a forged signature → ${forged.status} refused · ${(await forged.json()).error}`);

  const before = (await (await fetch(`${ISSUER}/r/${m.id}`)).json()).status;
  say("issuer", `mandate is ${before.status}, ${usd(before.spent)} spent of ${usd(L.total)}`);

  await pause("Pull the plug: revoke the mandate from your dashboard.");
  show("Open the mandate, look at its ledger, then press Revoke:", `${site}/account`);
  say("issuer", "waiting for you to revoke…");
  let live = "active";
  for (let i = 0; i < 300 && live === "active"; i++) { await sleep(2000); live = (await (await fetch(`${ISSUER}/r/${m.id}`)).json()).status.status; }
  if (live === "active") { await tripwise.revoke(m.id, "live demo finished"); say("tripwise", "you did not revoke, so Tripwise gave the mandate up itself"); }
  else say("you", `revoked it: the mandate is ${live}, and the sub-mandate went down with it`);
  say("airline", "its cached status is good for up to 30 seconds; waiting that out…");
  await sleep(31_000);
  await attempt("farescout", farescout, [got.token, sub.token], `${airline}/book`, body, `book ${flight.no} after revocation`);
  console.log("\ndone.");
} catch (e) {
  if (e) { console.error("\nfailed:", (e as Error).message); process.exitCode = 1; }
} finally {
  stop();
}
