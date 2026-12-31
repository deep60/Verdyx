/**
 * Server-side entry used only at build time by `scripts/prerender-legal.mjs`.
 *
 * Renders the homepage, the legal pages in full, and a static summary of each
 * public marketing page, so crawlers, AI answer engines and link previews that
 * don't run JavaScript see real text. The app replaces this markup when it
 * starts.
 */
/* eslint-disable react-refresh/only-export-components -- build-time SSR entry, never hot-reloaded */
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
import { DPA_META, DPA_UPDATED, DpaContent, DpaIntro } from "@/components/dpa-content";
import {
  QUESTIONNAIRE_META,
  QUESTIONNAIRE_UPDATED,
  QuestionnaireContent,
  QuestionnaireIntro,
} from "@/components/questionnaire-content";
import { SLA_META, SLA_UPDATED, SlaContent, SlaIntro } from "@/components/sla-content";
import { SUBPROCESSORS_META, SubprocessorsContent, SubprocessorsIntro } from "@/components/subprocessors-content";
import { TRUST_META, TRUST_UPDATED, TrustContent, TrustIntro } from "@/components/trust-content";
import rawBenchmark from "@/data/benchmark.json";
import {
  BENCHMARK_DIR,
  benchmarkDescription,
  fileTypeLabel,
  isSmallSample,
  ofTotal,
  pct,
  runDate,
  SMALL_SAMPLE,
  type BenchmarkData,
} from "@/lib/benchmark";
import { TEAM_PRICE, YEARLY_SAVING, usd } from "@/lib/billing";
import { BUSINESS, DEV_SURFACES, FALLBACK_ENGINES, HERO, PRINCIPLES, RECON, STEPS } from "@/lib/home-content";
import {
  API_META,
  ARCHITECTURE_META,
  BENCHMARK_META,
  HOME_META,
  LOGIN_META,
  PRICING_META,
  REGISTER_META,
  STATUS_META,
  type PageMeta,
} from "@/lib/page-meta";
import { SUBPROCESSORS_UPDATED } from "@/lib/subprocessors";
import { ENTERPRISE_POINTS, FREE_POINTS, INCLUDED, PRICING_FAQ, TEAM_POINTS } from "@/lib/pricing-content";

const benchmark = rawBenchmark as BenchmarkData;

export interface PrerenderedPage {
  /** URL path without the leading slash ("" for the homepage). Also the output file name, without `.html`. */
  path: string;
  title: string;
  description: string;
  html: string;
  /** Keep out of search and the sitemap. */
  noindex?: boolean;
  /** Source files, relative to frontend/, whose last commit dates the page in the sitemap. */
  sources?: string[];
  /** A known last-modified date (ISO 8601), used instead of `sources`. */
  lastmod?: string;
  /** Page-specific JSON-LD, added to the page's <head> next to the site-wide graph. */
  jsonLd?: object[];
}

const LINKS: [string, string][] = [
  ["/", "Home"],
  ["/pricing", "Pricing"],
  ["/api", "API, CLI and SDKs"],
  ["/benchmark", "Benchmark"],
  ["/architecture", "Architecture"],
  ["/status", "Status"],
  ["/trust", "Trust and security"],
  ["/register", "Create a free account"],
];

function Links({ except }: { except: string }) {
  return (
    <p className="mt-10 flex flex-wrap gap-x-4 gap-y-2 font-mono text-xs">
      {LINKS.filter(([href]) => href !== except).map(([href, label]) => (
        <a key={href} href={href} className="underline underline-offset-4">
          {label}
        </a>
      ))}
    </p>
  );
}

function render(body: ReactElement, nav = true): string {
  return renderToStaticMarkup(
    <main id="main-content" className="pb-20 pt-12 sm:pt-16">
      {nav && (
        <nav className="mx-auto mb-8 max-w-3xl px-4 font-mono text-xs sm:px-6 lg:px-8">
          <a href="/" className="underline underline-offset-4">
            Verdyx
          </a>
        </nav>
      )}
      {body}
    </main>,
  );
}

function page(
  path: string,
  meta: { title: string; description: string; noindex?: boolean },
  body: ReactElement,
  extra: Partial<PrerenderedPage> = {},
): PrerenderedPage {
  return {
    path,
    title: meta.title,
    description: meta.description,
    noindex: meta.noindex,
    html: render(body),
    ...extra,
  };
}

function List({ items }: { items: ReactNode[] }) {
  return (
    <ul className="mt-4 list-disc space-y-2 pl-5">
      {items.map((p, i) => (
        <li key={i}>{p}</li>
      ))}
    </ul>
  );
}

function H2({ children }: { children: ReactNode }) {
  return <h2 className="mt-10 text-2xl font-semibold tracking-tight">{children}</h2>;
}

/** A plain summary of a marketing page: heading, lead, key points, more sections, links. */
function summary(meta: PageMeta, heading: string, points: ReactNode[], more?: ReactNode): ReactElement {
  return (
    <article className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8">
      <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">{heading}</h1>
      <p className="mt-4 text-lg text-muted-foreground">{meta.description}</p>
      <ul className="mt-8 list-disc space-y-2 pl-5">
        {points.map((p, i) => (
          <li key={i}>{p}</li>
        ))}
      </ul>
      {more}
      <Links except={meta.path} />
    </article>
  );
}

function marketing(
  meta: PageMeta,
  heading: string,
  points: ReactNode[],
  extra: Partial<PrerenderedPage> & { more?: ReactNode } = {},
): PrerenderedPage {
  const { more, ...rest } = extra;
  return page(meta.path.slice(1), meta, summary(meta, heading, points, more), rest);
}

export function renderHomePage(): PrerenderedPage {
  const body = (
    <article className="mx-auto max-w-3xl px-4 sm:px-6 lg:px-8">
      <p className="font-mono text-xs uppercase tracking-[0.2em]">{HERO.eyebrow}</p>
      <h1 className="mt-4 text-3xl font-semibold tracking-tight sm:text-4xl">
        {HERO.lead} {HERO.highlight}
        {HERO.tail}
      </h1>
      <p className="mt-4 text-lg text-muted-foreground">
        {HERO.text}
      </p>
      <p className="mt-4">
        <a href="/register" className="underline underline-offset-4">
          Create a free account
        </a>{" "}
        or read the{" "}
        <a href="/api" className="underline underline-offset-4">
          CLI and API quickstart
        </a>
        .
      </p>

      <H2>How it works</H2>
      <ol className="mt-4 list-decimal space-y-2 pl-5">
        {STEPS.map((s) => (
          <li key={s.n}>
            <strong>{s.title}.</strong> {s.text}
          </li>
        ))}
      </ol>

      <H2>Built for businesses too</H2>
      <List
        items={BUSINESS.map((b) => (
          <>
            <strong>{b.title}.</strong> {b.text}
          </>
        ))}
      />

      <H2>File engines</H2>
      <p className="mt-2">Engines that vote on the verdict, and advisory engines that are shown but don&apos;t count.</p>
      <List
        items={FALLBACK_ENGINES.map((e) => (
          <>
            <strong>{e.name}</strong>: {e.description}
          </>
        ))}
      />

      <H2>Site inspection</H2>
      <p className="mt-2">
        A URL scan returns infrastructure, mail authentication, and a script-stripped look at the page: 36 checks in
        all.
      </p>
      <List
        items={RECON.map((r) => (
          <>
            <strong>{r.name}</strong>: {r.detail}
          </>
        ))}
      />

      <H2>Scan from wherever you ship</H2>
      <p className="mt-2">
        The same verdict and evidence, from your terminal, your code, your pipeline or your AI assistant.
      </p>
      <List
        items={DEV_SURFACES.map((d) => (
          <>
            <strong>{d.name}</strong>: {d.detail}
          </>
        ))}
      />

      <H2>What a verdict here means</H2>
      <List
        items={PRINCIPLES.map((p) => (
          <>
            <strong>{p.title}.</strong> {p.text}
          </>
        ))}
      />

      <Links except="/" />
    </article>
  );
  return {
    path: "",
    title: HOME_META.title,
    description: HOME_META.description,
    html: render(body, false),
    sources: ["client/src/pages/home.tsx", "client/src/lib/home-content.ts"],
  };
}

export function renderLegalPages(): PrerenderedPage[] {
  return [
    page(
      "privacy",
      PRIVACY_META,
      <LegalArticle title={PRIVACY_META.title} intro={<PrivacyIntro />}>
        <PrivacyContent />
      </LegalArticle>,
      { sources: ["client/src/components/legal-content.tsx", "client/src/lib/subprocessors.ts"] },
    ),
    page(
      "terms",
      TERMS_META,
      <LegalArticle title={TERMS_META.title} intro={<TermsIntro />}>
        <TermsContent />
      </LegalArticle>,
      { sources: ["client/src/components/legal-content.tsx"] },
    ),
    page(
      "sla",
      SLA_META,
      <LegalArticle title={SLA_META.title} intro={<SlaIntro />} updated={SLA_UPDATED}>
        <SlaContent />
      </LegalArticle>,
      { sources: ["client/src/components/sla-content.tsx"] },
    ),
    page(
      "trust",
      TRUST_META,
      <LegalArticle title={TRUST_META.title} intro={<TrustIntro />} updated={TRUST_UPDATED}>
        <TrustContent />
      </LegalArticle>,
      { sources: ["client/src/components/trust-content.tsx"] },
    ),
    page(
      "dpa",
      DPA_META,
      <LegalArticle title={DPA_META.title} intro={<DpaIntro />} updated={DPA_UPDATED}>
        <DpaContent />
      </LegalArticle>,
      { sources: ["client/src/components/dpa-content.tsx", "client/src/lib/subprocessors.ts"] },
    ),
    page(
      "subprocessors",
      SUBPROCESSORS_META,
      <LegalArticle title={SUBPROCESSORS_META.title} intro={<SubprocessorsIntro />} updated={SUBPROCESSORS_UPDATED}>
        <SubprocessorsContent />
      </LegalArticle>,
      { sources: ["client/src/components/subprocessors-content.tsx", "client/src/lib/subprocessors.ts"] },
    ),
    page(
      "security-questionnaire",
      QUESTIONNAIRE_META,
      <LegalArticle title={QUESTIONNAIRE_META.title} intro={<QuestionnaireIntro />} updated={QUESTIONNAIRE_UPDATED}>
        <QuestionnaireContent />
      </LegalArticle>,
      { sources: ["client/src/components/questionnaire-content.tsx", "client/src/lib/questionnaire.ts"] },
    ),
  ];
}

/** Sign-in and sign-up: a short static version, so these URLs don't fall back to another page's tags. */
export function renderAccountPages(): PrerenderedPage[] {
  const account = (meta: PageMeta, heading: string, lead: string, links: ReactElement, source: string) =>
    page(
      meta.path.slice(1),
      meta,
      <article className="mx-auto max-w-md px-4">
        <h1 className="text-2xl font-semibold tracking-tight">{heading}</h1>
        <p className="mt-2">{lead}</p>
        <p className="mt-6 text-sm">{links}</p>
      </article>,
      { sources: [source] },
    );
  return [
    account(
      REGISTER_META,
      "Create an account",
      "Scan files, links and emails with every engine. Free to start, no card needed.",
      <>
        Already have an account? <a href="/login">Sign in</a>. By signing up you agree to the{" "}
        <a href="/terms">terms</a> and the <a href="/privacy">privacy policy</a>.
      </>,
      "client/src/pages/register.tsx",
    ),
    account(
      LOGIN_META,
      "Welcome back",
      "Sign in to your account to continue.",
      <>
        New to Verdyx? <a href="/register">Create a free account</a>.
      </>,
      "client/src/pages/login.tsx",
    ),
  ];
}

/** FAQPage JSON-LD from the questions shown on /pricing. */
export function pricingFaqJsonLd(): object {
  return {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: PRICING_FAQ.map((f) => ({
      "@type": "Question",
      name: f.q,
      acceptedAnswer: { "@type": "Answer", text: f.a },
    })),
  };
}

export function renderMarketingPages(): PrerenderedPage[] {
  const c = benchmark.consensus;
  const byType = benchmark.byFileType ?? [];
  return [
    marketing(
      PRICING_META,
      "Pricing",
      [
        <>
          <strong>Free, $0</strong>: for trying Verdyx and occasional scans. {FREE_POINTS.join("; ")}.
        </>,
        <>
          <strong>
            Team, {usd(TEAM_PRICE.month)} a month or {usd(TEAM_PRICE.year)} a year per team
          </strong>{" "}
          (yearly saves {usd(YEARLY_SAVING)}): for security teams scanning every day. {TEAM_POINTS.join("; ")}.
        </>,
        <>
          <strong>Enterprise, custom pricing</strong>: for organisations that need guarantees.{" "}
          {ENTERPRISE_POINTS.join("; ")}.
        </>,
        "Prices are in US dollars; tax may be added where it applies.",
      ],
      {
        sources: [
          "client/src/pages/pricing.tsx",
          "client/src/lib/pricing-content.ts",
          "client/src/lib/plans.ts",
          "client/src/lib/billing.ts",
        ],
        jsonLd: [pricingFaqJsonLd()],
        more: (
          <>
            <H2>In every plan</H2>
            <List items={INCLUDED} />
            <H2>Questions</H2>
            <dl className="mt-4 space-y-4">
              {PRICING_FAQ.map((f) => (
                <div key={f.q}>
                  <dt className="font-medium">{f.q}</dt>
                  <dd className="mt-1">{f.a}</dd>
                </div>
              ))}
            </dl>
          </>
        ),
      },
    ),
    marketing(
      API_META,
      "API, CLI and SDKs",
      [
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
      ],
      { sources: ["client/src/pages/api-docs.tsx"] },
    ),
    marketing(
      { ...BENCHMARK_META, description: benchmarkDescription(benchmark) },
      "Detection benchmark",
      [
        <>
          Malware flagged: <strong>{pct(c.malware.flagged, c.malware.total)}</strong> (
          {ofTotal(c.malware.flagged, c.malware.total)} samples from {benchmark.set.families} families were called
          Malicious or Suspicious).
        </>,
        <>
          Clean files flagged: <strong>{pct(c.clean.flagged, c.clean.total)}</strong> (
          {ofTotal(c.clean.flagged, c.clean.total)} files from well-known software were wrongly called Malicious or
          Suspicious).
        </>,
        <>
          Run on {runDate(benchmark.ranAt)}, with hash lookups (VirusTotal, MalwareBazaar){" "}
          {benchmark.feeds ? "on" : "off"}, so the numbers show what the engines find in the file itself.
        </>,
        <>
          The method and scripts are <a href={BENCHMARK_DIR}>open source</a>, so anyone can repeat the run.
        </>,
      ],
      {
        lastmod: benchmark.ranAt,
        more: (
          <>
            <H2>Each engine</H2>
            <List
              items={benchmark.engines.map((e) => (
                <>
                  <strong>{e.name}</strong>: flagged {ofTotal(e.malware.flagged, e.malware.total)} malware samples (
                  {pct(e.malware.flagged, e.malware.total)}) and {ofTotal(e.clean.flagged, e.clean.total)} clean files (
                  {pct(e.clean.flagged, e.clean.total)}).
                </>
              ))}
            />
            {byType.length > 0 && (
              <>
                <H2>By file type</H2>
                <List
                  items={byType.map((g) => (
                    <>
                      <strong>{fileTypeLabel(g.name)}</strong>: {pct(g.consensus.flagged, g.consensus.total)} of{" "}
                      {g.consensus.total.toLocaleString("en-US")} flagged
                      {isSmallSample(g.consensus) && ` (small sample: fewer than ${SMALL_SAMPLE} files)`}.
                    </>
                  ))}
                />
              </>
            )}
          </>
        ),
      },
    ),
    marketing(
      ARCHITECTURE_META,
      "How a scan moves through Verdyx",
      [
        "Submit: a file, URL or email arrives from the web app, API, CLI, SDKs, GitHub Action, MCP or a connected bucket.",
        "Analyze: every engine that applies runs in parallel and returns a verdict, a confidence and its evidence.",
        "Decide: the consensus service weighs the counted votes into one verdict.",
        "Deliver: the report is saved, and signed webhooks, SIEM events and the threat feed are sent.",
      ],
      { sources: ["client/src/pages/architecture.tsx"] },
    ),
    // No lastmod: the page shows live data, so a date from the source would be wrong.
    marketing(STATUS_META, "Verdyx status", [
      "Live state of the API, scanning, sign-in and alerts.",
      "90 days of measured uptime for each component.",
      "Current and past incidents, with updates.",
    ]),
  ];
}

/** Every prerendered page, in sitemap order. */
export function renderAllPages(): PrerenderedPage[] {
  return [renderHomePage(), ...renderMarketingPages(), ...renderAccountPages(), ...renderLegalPages()];
}
