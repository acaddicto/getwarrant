/**
 * An agent uses an MCP server's tools under a mandate. Run with: npm run mcp
 *
 * Starts mcp-server.ts over stdio, has a principal sign a mandate ($200 in total, $100 an order, orders only), then
 * calls the tools the ways an agent might: without authority, within it, twice, over the limit, outside its scope,
 * and after the principal has revoked. The principal here signs with a scripted key; `npm run live` is the one where
 * you approve in a browser with a passkey.
 */
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { issueRootAssertion, signJson } from "@getwarrant/core";
import { AgentClient, warrantArgs } from "@getwarrant/node";
import { ISSUER, keys } from "./config.ts";

const now = () => Math.floor(Date.now() / 1000);
const say = (who: string, msg: string) => console.log(`${who.padEnd(10)} ${msg}`);
const failures: string[] = [];

// --- the principal signs a mandate for the assistant --------------------------------
const disco = await (await fetch(`${ISSUER}/.well-known/warrant.json`)).json();
const assertion = issueRootAssertion({ root: "demo-wallet", sub: "pw_demo_mcp_" + Date.now().toString(36), aud: disco.issuer, level: "high", iat: now(), exp: now() + 3600 }, keys.demoRoot);
const asPrincipal = async (path: string, body: unknown) => {
  const r = await fetch(ISSUER + path, { method: "POST", headers: { authorization: `Warrant-Principal ${assertion}`, "content-type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok) throw new Error(`${path}: ${j.error} ${j.message ?? ""}`);
  return j;
};
const assistant = new AgentClient(keys.assistant, ISSUER, { operator: "Office Assistant" });
await assistant.register();
const req = await assistant.requestMandate({ purpose: "Keep the office stocked", scope: { may: ["shop:order"], counterparties: ["mcp:office-supplies"] }, limits: { ccy: "USD", total: 20000, per_txn: 10000, confirm_over: 10000 }, delegation: { max_depth: 0, attenuate: true }, nbf: now(), exp: now() + 3600 });
const prep = await asPrincipal(`/requests/${req.request_id}/prepare`, { key: keys.principal.kid });
await asPrincipal(`/requests/${req.request_id}/approve`, { sig: signJson(JSON.parse(prep.payload_to_sign), keys.principal.secretKey) });
const got = (await assistant.awaitMandate(req.request_id, { timeoutMs: 15000 }))!;
say("principal", `signed ${got.mandate.id}: orders only, at mcp:office-supplies, $100 an order, $200 in total`);

// --- the assistant connects to the MCP server -----------------------------------------
const client = new Client({ name: "office-assistant", version: "0.1.0" });
await client.connect(new StdioClientTransport({ command: "npx", args: ["tsx", "mcp-server.ts"], stderr: "inherit" }));
say("assistant", `connected; tools: ${(await client.listTools()).tools.map((t) => t.name).join(", ")}`);

type Args = Record<string, unknown>;
const withWarrant = (args: Args) => ({ ...args, _warrant: warrantArgs([got.token], args, (h) => assistant.sign(h, "mcp:office-supplies")) });
async function call(what: string, tool: string, args: Args, expect: string) {
  const res: any = await client.callTool({ name: tool, arguments: args });
  const out = JSON.parse(res.content[0].text);
  const outcome = res.isError ? out.error : "ok";
  say("assistant", `${what} → ${res.isError ? `refused · ${out.error}: ${out.message}` : `done · ${JSON.stringify(out)}`}`);
  if (outcome !== expect) failures.push(`${what}: expected ${expect}, got ${outcome}`);
}

const order = { sku: "PAPER-A4", qty: 1, amount: 4500, ccy: "USD", order_key: "po-1001" };
await call("order paper with no mandate attached", "place_order", order, "mandate_required");
const signed = withWarrant(order);
await call("order paper, $45", "place_order", signed, "ok");
await call("send the very same signed call again", "place_order", signed, "replayed");
await call("order toner, $150 (over $100 an order)", "place_order", withWarrant({ sku: "TONER-XL", qty: 1, amount: 15000, ccy: "USD", order_key: "po-1002" }), "over_limit");
await call("cancel an order (not in the mandate)", "cancel_order", withWarrant({ order: "ORD-1" }), "out_of_scope");

await asPrincipal(`/mandates/${got.mandate.id}/revoke`, { reason: "demo finished" });
say("principal", "revoked the mandate; the server's cached status is good for up to 30 seconds, waiting that out…");
await new Promise((r) => setTimeout(r, 31_000));
await call("order paper after revocation", "place_order", withWarrant({ ...order, order_key: "po-1003" }), "revoked");

await client.close();
if (failures.length) { console.error("\nFAILED\n" + failures.join("\n")); process.exit(1); }
console.log("\ndone: the server ran one order and refused the rest, and every decision is in the mandate's ledger.");
