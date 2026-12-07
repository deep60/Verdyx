/**
 * Titles and descriptions of the public marketing pages, in one place.
 *
 * The pages use them in <SEO>, and the build writes them into each page's
 * static HTML (scripts/prerender-legal.mjs), so crawlers and link previews
 * that don't run JavaScript see the same text as the browser.
 */
export interface PageMeta {
  path: string;
  title: string;
  description: string;
}

export const HOME_META: PageMeta = {
  path: "/",
  title: "Verdyx — Malware verdicts you can audit",
  description:
    "Verdyx runs several engines on one file and shows every vote, its confidence, and the evidence. URL scans cover DNS, TLS, mail auth, and the page.",
};

export const PRICING_META: PageMeta = {
  path: "/pricing",
  title: "Pricing",
  description:
    "Verdyx is free to start. Team raises the limits for a whole team; Enterprise adds invoicing, a written agreement and an uptime SLA.",
};

export const BENCHMARK_META: PageMeta = {
  path: "/benchmark",
  title: "Detection benchmark",
  description:
    "How often Verdyx flags known malware and wrongly flags clean software, measured on real samples with hash lookups turned off, broken down by engine and file type.",
};

export const ARCHITECTURE_META: PageMeta = {
  path: "/architecture",
  title: "Architecture — Verdyx",
  description:
    "Watch a scan move through Verdyx: API gateway, queue, every engine in parallel, then a consensus verdict, with engine states live.",
};

export const API_META: PageMeta = {
  path: "/api",
  title: "API, CLI and SDKs — Verdyx",
  description:
    "Scan files and links from your terminal, your code, your CI or your AI assistant. A CLI, Python and JavaScript SDKs, a GitHub Action and a REST API.",
};

export const STATUS_META: PageMeta = {
  path: "/status",
  title: "Status",
  description:
    "Whether Verdyx's API, scanning, sign-in and alerts are working now, 90 days of uptime, and incidents.",
};
