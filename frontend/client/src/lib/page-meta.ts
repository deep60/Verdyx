/**
 * Titles and descriptions of the public marketing pages, in one place.
 *
 * The pages use them in <SEO>, and the build writes them into each page's
 * static HTML (scripts/prerender-legal.mjs), so crawlers and link previews
 * that don't run JavaScript see the same text as the browser.
 */
import { TEAM_PRICE, usd } from "@/lib/billing";

export interface PageMeta {
  path: string;
  title: string;
  description: string;
  /** Kept out of search and the sitemap (sign-in, for example). */
  noindex?: boolean;
}


export const HOME_META: PageMeta = {
  path: "/",
  title: "Verdyx — Multi-engine malware & URL scanner with evidence",
  description:
    "Scan files, links and emails with several malware engines at once and see every engine's vote, confidence and evidence. Free to start, with an API and CLI.",
};

export const PRICING_META: PageMeta = {
  path: "/pricing",
  title: "Pricing: Free, Team and Enterprise plans",
  description:
    `Free to start with every engine and the API. Team is ${usd(TEAM_PRICE.month)} a month per team, with 50,000 scans and a 14-day trial. Enterprise adds invoicing and a 99.9% SLA.`,
};

/** The pages use benchmarkDescription() from lib/benchmark instead, which adds the measured rates. */
export const BENCHMARK_META: PageMeta = {
  path: "/benchmark",
  title: "Malware detection & false-positive benchmark",
  description:
    "How often Verdyx flags known malware and wrongly flags clean software, with hash lookups off. Results by engine and file type; the method is open source.",
};

export const ARCHITECTURE_META: PageMeta = {
  path: "/architecture",
  title: "How Verdyx works: parallel engines, one verdict",
  description:
    "Follow a scan through Verdyx: API gateway, queue, every engine in parallel, then a weighted consensus verdict, with signed webhooks and SIEM events.",
};

export const API_META: PageMeta = {
  path: "/api",
  title: "Malware scanning API, CLI and SDKs",
  description:
    "Scan files and URLs from code, CI or your AI assistant: a REST API, the verdyx CLI, Python and JavaScript SDKs, a GitHub Action and an MCP server.",
};

export const STATUS_META: PageMeta = {
  path: "/status",
  title: "Verdyx status and uptime",
  description:
    "Live status of the Verdyx API, scanning, sign-in and alerts, with 90 days of uptime for each component and the incident history.",
};

export const REGISTER_META: PageMeta = {
  path: "/register",
  title: "Create a free Verdyx account",
  description:
    "Create a free Verdyx account, no card needed. Scan files, links and emails with every engine, keep your results, and get an API key for the CLI and SDKs.",
};

export const LOGIN_META: PageMeta = {
  path: "/login",
  title: "Sign in",
  description: "Sign in to Verdyx to scan files, links and emails and see your results.",
  noindex: true,
};
