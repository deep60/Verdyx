/**
 * The homepage's copy, shared with the build's static HTML for /
 * (src/legal-prerender.tsx), so crawlers see the same text as the browser.
 */
import type { ApiEngine } from "@/lib/api-types";

/** Shown until the live engine list loads, so the section is never empty. */
export const FALLBACK_ENGINES: ApiEngine[] = [
  { id: "static", name: "Static Analyzer", description: "Executable header parsing (PE/ELF/Mach-O), section entropy, and string/IoC extraction" },
  { id: "hash", name: "Hash Analyzer", description: "SHA-256, MD5 and SHA-1, checked against MalwareBazaar" },
  { id: "heuristic", name: "Heuristic Engine", description: "Behavioral patterns that don't need a named signature" },
  { id: "signature", name: "Signature Matcher", description: "Known-bad byte sequences and packer names" },
  { id: "yara", name: "YARA Engine", description: "The YARA-Forge extended rule pack, over 10,000 rules" },
  { id: "clamav", name: "ClamAV Scanner", description: "Signature sweep when a ClamAV server is connected" },
  { id: "pe_model", name: "Windows Program Model", type: "ml", description: "A LightGBM model trained on EMBER2024, for .exe and .dll files" },
];

export const DEV_SURFACES = [
  { name: "CLI", detail: "verdyx scan, with CI exit codes" },
  { name: "Python and JavaScript", detail: "One call returns the verdict and every vote" },
  { name: "GitHub Action", detail: "Scan build artifacts on every push" },
  { name: "AI assistants", detail: "An MCP server for Claude, Cursor and others" },
];

export const RECON: { name: string; detail: string }[] = [
  { name: "Network and host", detail: "IP, ASN, open ports, co-hosted names, redirect chain." },
  { name: "TLS and headers", detail: "Certificate, grade, HSTS, CSP, WAF, mixed content." },
  { name: "DNS and mail", detail: "Records, DNSSEC, SPF, DKIM, DMARC, RDAP." },
  { name: "Page and threats", detail: "Forms, scripts, trackers, blocklists, favicon hash." },
  { name: "Bug bounty recon", detail: "Subdomains, takeovers, archived URLs, JS endpoints, exposed keys." },
];

/** The top of the page, in plain words for someone who has never used a scanner. */
export const HERO = {
  eyebrow: "Free beta · files, links and emails",
  lead: "Is this file or link",
  highlight: "safe",
  tail: "?",
  text:
    "Find out before you open it. Drop in a file or paste a link. Verdyx checks it with several virus scanners and AI models at the same time, " +
    "then tells you in plain words whether it's safe, suspicious or dangerous, and shows you why.",
};

export const STEPS = [
  { n: "1", title: "Drop it in", text: "A file, a link, or an email you're not sure about." },
  { n: "2", title: "Many scanners check it", text: "Each one looks at the same thing, all at the same time." },
  { n: "3", title: "One clear answer", text: "Safe, suspicious or dangerous, decided by what most scanners found." },
  { n: "4", title: "See the reasons", text: "What each scanner found, so you don't have to just take our word for it." },
];

/** For businesses: what Verdyx does beyond a one-off check. */
export const BUSINESS = [
  {
    title: "Watch your websites",
    text: "Verdyx rescans your verified domains on a schedule and alerts you when something new turns up, instantly or in a daily email.",
  },
  {
    title: "Reports you can share",
    text: "A security report for each domain, ready to keep on file or send to a client.",
  },
  {
    title: "Fits how your team works",
    text: "An API, a CLI, and a GitHub Action that stops risky builds. Findings can open GitHub issues that close when a retest passes.",
  },
  {
    title: "Evidence, not a black box",
    text: "Every result shows which scanner found what, so your team and your auditors can check the work.",
  },
];

export const PRINCIPLES = [
  {
    title: "No invented verdicts",
    text: "A hash no source knows comes back as No verdict, not Clean. Confidence is what the engine reported, never a default.",
  },
  {
    title: "Advisory engines don't vote",
    text: "The ML model is shown on every case, but until it's trained on real data its prediction doesn't count.",
  },
  {
    title: "Failures are visible",
    text: "An engine that errors or is switched off is listed on the case with the reason, instead of silently counting as clean.",
  },
  {
    title: "Your scans are yours",
    text: "Submissions and results are tied to your account. Nobody else can list them.",
  },
];
