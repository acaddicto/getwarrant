/**
 * An MCP server whose tools only run under a mandate a person signed.
 *
 * It sells office supplies. `search_catalog` is open to anyone; `place_order` and `cancel_order` are wrapped with
 * `guardTool`, so the calling agent has to pass its mandate and a signature over the exact arguments in `_warrant`.
 * The server checks scope, limits and revocation itself and writes every decision to the mandate's ledger.
 *
 * Speaks MCP over stdio: point any MCP client at `npx tsx mcp-server.ts`, or run `npm run mcp` for a scripted client.
 */
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import { guardTool, toolErrorResult, Verifier } from "@getwarrant/node";
import { ISSUER, keys } from "./config.ts";

const verifier = new Verifier({
  issuer: ISSUER,
  counterparty: "mcp:office-supplies", // the name agents put in scope.counterparties
  key: keys.shop, // demo key; a real server loads its own from a secret store
  trustedRoots: { "demo-wallet": keys.demoRoot.publicKey },
});

// What the agent adds to a guarded tool's arguments.
const warrant = z.object({ mandate: z.string(), kid: z.string(), sig: z.string(), confirm: z.string().optional() }).optional().describe("Mandate chain and the agent's signature over the other arguments");
const text = (value: unknown) => ({ content: [{ type: "text" as const, text: JSON.stringify(value) }] });

const catalog = [{ sku: "PAPER-A4", name: "A4 paper, 5 reams", price: 4500 }, { sku: "TONER-XL", name: "Toner cartridge XL", price: 15000 }];
const server = new McpServer({ name: "office-supplies", version: "0.1.0" });

server.registerTool("search_catalog", { description: "List what can be ordered. Prices are in US cents.", inputSchema: {} }, async () => text({ ccy: "USD", items: catalog }));

const placeOrder = guardTool(
  verifier,
  { action: "shop:order", amount: (a: any) => ({ amount: a.amount, ccy: a.ccy }) },
  async (args: any, w) => {
    const item = catalog.find((i) => i.sku === args.sku);
    if (!item || item.price * args.qty !== args.amount) return text({ error: "price_mismatch" });
    return text({ order: "ORD-" + w.ledger?.ref.slice(-6), sku: args.sku, qty: args.qty, charged: args.amount, ledger: w.ledger?.ref });
  },
);
server.registerTool(
  "place_order",
  { description: "Order an item. Needs a mandate that covers shop:order at mcp:office-supplies.", inputSchema: { sku: z.string(), qty: z.number().int().positive(), amount: z.number().int(), ccy: z.string(), order_key: z.string().describe("Unique per order, so two identical orders are two actions"), _warrant: warrant } },
  async (args) => placeOrder(args).catch(toolErrorResult),
);

const cancelOrder = guardTool(verifier, { action: "shop:cancel" }, async (args: any) => text({ cancelled: args.order }));
server.registerTool(
  "cancel_order",
  { description: "Cancel an order. Needs a mandate that covers shop:cancel.", inputSchema: { order: z.string(), _warrant: warrant } },
  async (args) => cancelOrder(args).catch(toolErrorResult),
);

await server.connect(new StdioServerTransport());
