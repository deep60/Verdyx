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

export const STEPS = [
  { n: "1", title: "Ingest", text: "The gateway stores the file or URL with its SHA-256." },
  { n: "2", title: "Engines", text: "Every engine reads the same artifact, in parallel." },
  { n: "3", title: "Consensus", text: "A majority vote of the engines that returned a verdict. The rest are named, not counted." },
  { n: "4", title: "Report", text: "The case keeps each vote, its confidence, and the evidence behind it." },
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
