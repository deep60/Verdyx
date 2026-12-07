/**
 * Server-side entry used only at build time by `scripts/prerender-legal.mjs`.
 *
 * Renders the legal pages in full, and a short static summary of each public
 * marketing page, so crawlers and link previews that don't run JavaScript see
 * real text. The app replaces this markup when it starts.
 */
import type { ReactElement, ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { LegalArticle } from "@/components/legal-article";
import {
  PRIVACY_META,
  PrivacyContent,
  PrivacyIntro,
  TERMS_META,
  TermsContent,
  TermsIntro,
} from "@/components/legal-content";
import { SLA_META, SLA_UPDATED, SlaContent, SlaIntro } from "@/components/sla-content";
import {
  API_META,
  ARCHITECTURE_META,
  BENCHMARK_META,
  PRICING_META,
  STATUS_META,
  type PageMeta,
} from "@/lib/page-meta";

export interface PrerenderedPage {
  /** Output file name without `.html`, and the URL path without the leading slash. */
  path: string;
  title: string;
  description: string;
  html: string;
}

const LINKS: [string, string][] = [
  ["/", "Home"],
  ["/pricing", "Pricing"],
  ["/api", "API, CLI and SDKs"],
  ["/benchmark", "Benchmark"],
  ["/architecture", "Architecture"],
  ["/status", "Status"],
  ["/register", "Create a free account"],
];

function page(path: string, meta: { title: string; description: string }, body: ReactElement): PrerenderedPage {
  const html = renderToStaticMarkup(
    <main id="main-content" className="pb-20 pt-12 sm:pt-16">
      <nav className="mx-auto mb-8 max-w-3xl px-4 font-mono text-xs sm:px-6 lg:px-8">
        <a href="/" className="underline underline-offset-4">
          Verdyx
        </a>
      </nav>
      {body}
    </main>,
  );
  return { path, title: meta.title, description: meta.description, html };
}

/** A plain summary of a marketing page: heading, lead, key points, links. */
function summary(meta: PageMeta, heading: string, points: ReactNode[]): ReactElement {
  return (
    <article className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8">
      <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">{heading}</h1>
      <p className="mt-4 text-lg text-muted-foreground">{meta.description}</p>
      <ul className="mt-8 list-disc space-y-2 pl-5">
        {points.map((p, i) => (
          <li key={i}>{p}</li>
        ))}
      </ul>
      <p className="mt-10 flex flex-wrap gap-x-4 gap-y-2 font-mono text-xs">
        {LINKS.filter(([href]) => href !== meta.path).map(([href, label]) => (
          <a key={href} href={href} className="underline underline-offset-4">
            {label}
          </a>
        ))}
      </p>
    </article>
  );
}

function marketing(meta: PageMeta, heading: string, points: ReactNode[]): PrerenderedPage {
  return page(meta.path.slice(1), meta, summary(meta, heading, points));
}

export function renderLegalPages(): PrerenderedPage[] {
  return [
    page(
      "privacy",
      PRIVACY_META,
      <LegalArticle title={PRIVACY_META.title} intro={<PrivacyIntro />}>
        <PrivacyContent />
      </LegalArticle>,
    ),
    page(
      "terms",
      TERMS_META,
      <LegalArticle title={TERMS_META.title} intro={<TermsIntro />}>
        <TermsContent />
      </LegalArticle>,
    ),
    page(
      "sla",
      SLA_META,
      <LegalArticle title={SLA_META.title} intro={<SlaIntro />} updated={SLA_UPDATED}>
        <SlaContent />
      </LegalArticle>,
    ),
  ];
}

export function renderMarketingPages(): PrerenderedPage[] {
  return [
    marketing(PRICING_META, "Pricing", [
      "Free: every engine and the API, with per-person scan limits.",
      "Team: higher limits for a whole team, team API keys, storage connections and SIEM.",
      "Enterprise: limits set to fit your organisation, invoicing and a written agreement.",
      "Every plan runs every engine and returns per-engine evidence with the verdict.",
    ]),
    marketing(API_META, "API, CLI and SDKs", [
      <>
        REST API at <code>https://api.verdyx.dev/api/v1</code>, authenticated with an API key.
      </>,
      <>
        <code>npm install -g verdyx</code>: the <code>verdyx</code> CLI, the JavaScript and TypeScript SDK, and an MCP
        server for AI assistants.
      </>,
      <>
        <code>pip install verdyx</code>: the Python SDK.
      </>,
      "A GitHub Action that scans build artifacts and fails the job on a bad verdict.",
    ]),
    marketing(BENCHMARK_META, "Detection benchmark", [
      "Real malware samples and clean files, scanned with known-malware hash lookups turned off.",
      "Results for every engine and file type, including what Verdyx misses and what it wrongly flags.",
      "The method and scripts are open source, so anyone can repeat the run.",
    ]),
    marketing(ARCHITECTURE_META, "How a scan moves through Verdyx", [
      "Submit: a file, URL or email arrives from the web app, API, CLI, SDKs, GitHub Action, MCP or a connected bucket.",
      "Analyze: every engine that applies runs in parallel and returns a verdict, a confidence and its evidence.",
      "Decide: the consensus service weighs the counted votes into one verdict.",
      "Deliver: the report is saved, and signed webhooks, SIEM events and the threat feed are sent.",
    ]),
    marketing(STATUS_META, "Verdyx status", [
      "Live state of the API, scanning, sign-in and alerts.",
      "90 days of measured uptime for each component.",
      "Current and past incidents, with updates.",
    ]),
  ];
}
