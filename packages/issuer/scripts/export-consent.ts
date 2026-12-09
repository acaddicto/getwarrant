// Writes web/consent.html from the CONSENT_HTML template so the page can be hosted statically (getwarrant.dev on
// Cloudflare Pages). WARRANT_BASE pins the issuer the page talks to; without it the page falls back to ?issuer=.
import { writeFileSync } from "node:fs";
import { CONSENT_HTML } from "../site/consent.ts";

const PROD = "https://vvnvwrefyrrapjhmpajr.supabase.co/functions/v1/warrant";
const base = (process.env.WARRANT_BASE ?? PROD).replace(/\/$/, "");
if (base && !/^https:\/\/[a-z0-9.-]+(\/[\w./-]*)?$/i.test(base)) throw new Error(`WARRANT_BASE is not an https URL: ${base}`);
const tag = '<meta name="warrant-issuer" content="">';
if (!CONSENT_HTML.includes(tag)) throw new Error("consent template has no warrant-issuer meta tag");
const html = CONSENT_HTML.replace(tag, `<meta name="warrant-issuer" content="${base}">`);
writeFileSync(new URL("../web/consent.html", import.meta.url), html);
console.log("wrote web/consent.html", html.length, "bytes, issuer:", base || "(unpinned)");
