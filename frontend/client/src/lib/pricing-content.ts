/**
 * The pricing page's copy, shared with the build's static HTML for /pricing
 * (src/legal-prerender.tsx), so crawlers see the same plans and answers.
 */

/** What every plan includes. Every line maps to something running. */
export const INCLUDED = [
  "File scans with every voting engine, per-engine evidence, and the consensus",
  "URL scans: redirect chain, TLS, DNS and mail auth, page checks, domain age, URLhaus, ThreatFox, VirusTotal and Google Safe Browsing",
  "Email scans: upload an .eml and get the headers, links and attachments checked",
  "36 website inspection checks",
  "Uploads up to 100 MB",
  "The CLI, Python and JavaScript SDKs, the GitHub Action and the REST API",
  "Private results: your scans are tied to your account and the teams you choose",
];

export const FREE_POINTS = ["10 scans a minute, 100 a day, per person", "Teams of up to 50", "Every engine and the API"];
export const TEAM_POINTS = [
  "50,000 team scans a month",
  "60 scans a minute and 2,000 a day per person",
  "Up to 200 members and 50 team API keys",
  "10 storage connections",
];
export const ENTERPRISE_POINTS = [
  "Limits set to fit your organisation",
  "99.9% uptime SLA with service credits",
  "1-hour response for critical issues",
  "Invoicing and a written agreement",
];

export const PRICING_FAQ: { q: string; a: string }[] = [
  {
    q: "How does the free trial work?",
    a: "A team's first Team subscription starts with 14 days free. You add a card on Stripe's page; nothing is charged until the trial ends, and you can cancel before then from the team's settings.",
  },
  {
    q: "Can I cancel any time?",
    a: "Yes, from Manage billing in the team's settings. The team keeps Team until the end of the period you paid for, then goes back to Free. Nothing is deleted.",
  },
  {
    q: "Who can see my scans?",
    a: "Only you, and the teams you choose to save them to. Results are tied to your account and nobody else can list them.",
  },
  {
    q: "Can I use it in CI?",
    a: "Yes. The CLI and the GitHub Action exit with a failing code when a verdict reaches the level you choose, so a malicious artifact stops the build.",
  },
  {
    q: "How do I pay?",
    a: "Team is paid by card through Stripe, which emails receipts and invoices. Enterprise is invoiced.",
  },
  {
    q: "Is there a limit on the Free plan?",
    a: "Each person can start 10 scans a minute and 100 a day, or per IP address when signed out. Going over returns HTTP 429 with a Retry-After header.",
  },
];
