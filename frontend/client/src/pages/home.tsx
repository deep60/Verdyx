import { Navigation } from "@/components/navigation";
import { LiveFlow } from "@/components/diagrams/live-flow";
import { CasePreview } from "@/components/case-preview";
import { Footer } from "@/components/footer";
import { Button } from "@/components/ui/button";
import { Link } from "wouter";
import { useEffect } from "react";
import { useQuery } from "@tanstack/react-query";
import { SEO } from "@/components/seo";
import { HOME_META } from "@/lib/page-meta";
import { BUSINESS, DEV_SURFACES, FALLBACK_ENGINES, HERO, PRINCIPLES, RECON, STEPS } from "@/lib/home-content";
import type { ApiEngine } from "@/lib/api-types";
import { ENGINE_STATE_LABEL, engineState, isMlEngine, votingEngines } from "@/lib/engines";

const STATE_DOT = {
  voting: "bg-success",
  advisory: "bg-warning",
  off: "bg-muted-foreground/50",
} as const;

const DEV_SNIPPET = `$ verdyx scan invoice.exe https://paypa1.com/login

MALICIOUS  invoice.exe               4/5 engines flagged it
MALICIOUS  https://paypa1.com/login  3/3 engines flagged it

$ echo $?
2    # a failing exit code stops the build`;

function scrollToLocationHash() {
  const id = window.location.hash.replace(/^#/, "");
  if (!id) return;
  document.getElementById(id)?.scrollIntoView({ behavior: "smooth" });
}

export default function Home() {
  const { data: liveEngines, isError: enginesFailed } = useQuery<ApiEngine[]>({
    queryKey: ["/api/engines"],
  });
  const engines = liveEngines && liveEngines.length > 0 ? liveEngines : null;
  const voting = engines ? votingEngines(engines).length : null;

  useEffect(() => {
    scrollToLocationHash();
    window.addEventListener("hashchange", scrollToLocationHash);
    window.addEventListener("pushState", scrollToLocationHash);
    window.addEventListener("replaceState", scrollToLocationHash);
    return () => {
      window.removeEventListener("hashchange", scrollToLocationHash);
      window.removeEventListener("pushState", scrollToLocationHash);
      window.removeEventListener("replaceState", scrollToLocationHash);
    };
  }, []);

  return (
    <div className="flex min-h-screen flex-col bg-background text-foreground">
      <SEO title={HOME_META.title} description={HOME_META.description} path={HOME_META.path} />
      <Navigation />

      <main id="main-content" tabIndex={-1}>
        <section className="border-b border-border">
          <div className="mx-auto grid max-w-7xl items-start gap-10 px-4 py-10 sm:px-6 sm:py-14 lg:grid-cols-12 lg:gap-12 lg:px-8 lg:py-16">
            <div className="animate-fade-up lg:col-span-5 lg:pt-2">
              <p className="inline-flex items-center gap-2 text-sm text-muted-foreground">
                <span className="h-2 w-2 rounded-full bg-mark" aria-hidden />
                {HERO.eyebrow}
              </p>
              <h1 className="mt-4 font-display text-[2.25rem] font-medium leading-[1.02] tracking-[-0.045em] text-balance sm:text-5xl lg:text-[4rem]">
                {HERO.lead} <span className="mark-highlight">{HERO.highlight}</span>
                {HERO.tail}
              </h1>
              <p className="mt-5 max-w-md text-[15px] leading-relaxed text-foreground/80 sm:text-base">
                {HERO.text}
              </p>
              <div className="mt-7 flex flex-col gap-3 sm:flex-row">
                <Link href="/dashboard">
                  <Button size="lg" variant="mark" className="w-full sm:w-auto">
                    Check a file or link
                  </Button>
                </Link>
                <Link href="/api">
                  <Button size="lg" variant="outline" className="w-full bg-transparent sm:w-auto">
                    For developers
                  </Button>
                </Link>
              </div>
              <dl className="mt-10 grid grid-cols-3 gap-3 border-t border-border pt-5">
                <div>
                  <dt className="text-xs text-muted-foreground">Scanners</dt>
                  <dd className="mt-1 font-mono text-lg tabular-nums" aria-busy={voting === null && !enginesFailed}>
                    {voting !== null ? (
                      voting
                    ) : enginesFailed ? (
                      <a href="#capabilities" className="hit-area text-base underline underline-offset-4">
                        See list
                      </a>
                    ) : (
                      <span className="inline-block h-[1lh] w-8 bg-foreground/10 motion-safe:animate-pulse">
                        <span className="sr-only">Loading</span>
                      </span>
                    )}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-muted-foreground">Website checks</dt>
                  <dd className="mt-1 font-mono text-lg tabular-nums">36</dd>
                </div>
                <div>
                  <dt className="text-xs text-muted-foreground">Price</dt>
                  <dd className="mt-1 font-mono text-lg">Free beta</dd>
                </div>
              </dl>
            </div>
            <div className="animate-fade-up [animation-delay:150ms] lg:col-span-7">
              <CasePreview />
            </div>
          </div>
        </section>

        <section className="border-b border-border">
          <h2 className="sr-only">How it works</h2>
          <ol className="mx-auto grid max-w-7xl sm:grid-cols-2 lg:grid-cols-4">
            {STEPS.map((step) => (
              <li
                key={step.n}
                className="border-b border-border px-4 py-5 sm:px-6 sm:[&:nth-child(odd)]:border-r lg:border-b-0 lg:border-r lg:px-8 lg:py-6 lg:last:border-r-0"
              >
                <div className="font-mono text-xs text-mark-ink">0{step.n}</div>
                <h3 className="mt-2 text-lg font-medium tracking-[-0.03em]">{step.title}</h3>
                <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{step.text}</p>
              </li>
            ))}
          </ol>
        </section>

        <section id="business" className="scroll-mt-14 border-b border-border" aria-labelledby="business-heading">
          <div className="mx-auto grid max-w-7xl gap-10 px-4 py-14 sm:px-6 lg:grid-cols-12 lg:gap-16 lg:px-8 lg:py-20">
            <div className="lg:col-span-4">
              <h2 id="business-heading" className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">
                Built for businesses too.
              </h2>
              <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                The same checks, running on your own websites and inside your team's tools, with evidence you can
                show a client or an auditor.
              </p>
              <div className="mt-6 flex flex-col gap-3 sm:flex-row lg:flex-col xl:flex-row">
                <Link href="/pricing">
                  <Button size="lg" variant="mark" className="w-full sm:w-auto">
                    See plans
                  </Button>
                </Link>
                <Link href="/api">
                  <Button size="lg" variant="outline" className="w-full bg-transparent sm:w-auto">
                    Read the API docs
                  </Button>
                </Link>
              </div>
            </div>
            <ul className="grid border-t border-border sm:grid-cols-2 lg:col-span-8">
              {BUSINESS.map((b) => (
                <li key={b.title} className="border-b border-border py-5 sm:px-5 sm:[&:nth-child(odd)]:border-r sm:[&:nth-child(odd)]:pl-0">
                  <h3 className="text-base font-medium tracking-[-0.02em]">{b.title}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{b.text}</p>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section id="capabilities" className="scroll-mt-14 border-b border-border">
          <div className="mx-auto grid max-w-7xl gap-12 px-4 py-14 sm:px-6 lg:grid-cols-2 lg:gap-16 lg:px-8 lg:py-20">
            <div>
              <h2 className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">File engines</h2>
              <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                Live from the analysis engine. A green dot votes on the verdict; advisory engines are shown but
                don't count.
              </p>
              <ul className="mt-6 grid gap-px overflow-hidden rounded-lg border border-border bg-border sm:grid-cols-2">
                {(engines ?? FALLBACK_ENGINES).map((engine) => {
                  const state = engines ? engineState(engine) : null;
                  return (
                    <li
                      key={engine.id}
                      className="bg-background p-4 transition-colors hover:bg-muted/20 sm:last:odd:col-span-2"
                      title={engine.description ?? undefined}
                    >
                      <div className="flex items-center gap-2">
                        <span
                          className={`h-2 w-2 shrink-0 rounded-full ${state ? STATE_DOT[state] : "bg-muted-foreground/30"}`}
                          aria-hidden
                        />
                        <span className="min-w-0 flex-1 truncate text-sm font-medium">{engine.name}</span>
                        {isMlEngine(engine) && (
                          <span
                            className="shrink-0 rounded border border-border px-1.5 py-px font-mono text-[10px] uppercase tracking-[0.08em] text-muted-foreground"
                            title="Machine learning"
                          >
                            ML
                          </span>
                        )}
                        {state && state !== "voting" && (
                          <span className="font-mono text-xs uppercase tracking-[0.08em] text-muted-foreground">
                            {ENGINE_STATE_LABEL[state]}
                          </span>
                        )}
                      </div>
                      <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-muted-foreground">
                        {engine.description}
                      </p>
                    </li>
                  );
                })}
              </ul>
            </div>
            <div>
              <h2 className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">Site inspection</h2>
              <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                A URL scan returns infrastructure, mail authentication, and a script-stripped look at the page. Favicons stay on the same host.
              </p>
              <ul className="mt-6 border-t border-border">
                {RECON.map((group) => (
                  <li key={group.name} className="border-b border-border py-4">
                    <h3 className="text-sm font-medium">{group.name}</h3>
                    <p className="mt-1 text-sm leading-relaxed text-muted-foreground">{group.detail}</p>
                  </li>
                ))}
              </ul>
              <Link
                href="/dashboard"
                className="hit-area mt-5 inline-block text-sm underline decoration-foreground/40 underline-offset-4 hover:decoration-foreground"
              >
                Run a URL in the console
              </Link>
            </div>
          </div>
        </section>

        <section id="developers" className="scroll-mt-14 border-b border-border" aria-labelledby="dev-heading">
          <div className="mx-auto grid max-w-7xl items-center gap-10 px-4 py-14 sm:px-6 lg:grid-cols-12 lg:gap-16 lg:px-8 lg:py-20">
            <div className="lg:col-span-5">
              <h2 id="dev-heading" className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">
                Scan from wherever you ship.
              </h2>
              <p className="mt-2 max-w-md text-sm leading-relaxed text-muted-foreground">
                The same verdict and evidence, from your terminal, your code, your pipeline or your AI assistant.
              </p>
              <ul className="mt-6 border-t border-border">
                {DEV_SURFACES.map((d) => (
                  <li key={d.name} className="grid gap-0.5 border-b border-border py-3 sm:grid-cols-[11rem_minmax(0,1fr)] sm:gap-4">
                    <span className="text-sm font-medium">{d.name}</span>
                    <span className="text-sm text-muted-foreground">{d.detail}</span>
                  </li>
                ))}
              </ul>
              <Link
                href="/api"
                className="hit-area mt-5 inline-block text-sm underline decoration-foreground/40 underline-offset-4 hover:decoration-foreground"
              >
                Read the quickstart
              </Link>
            </div>
            <div className="lg:col-span-7">
              <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
                <div className="flex items-center gap-1.5 border-b border-border px-4 py-2.5">
                  <span className="h-2.5 w-2.5 rounded-full bg-muted-foreground/25" />
                  <span className="h-2.5 w-2.5 rounded-full bg-muted-foreground/25" />
                  <span className="h-2.5 w-2.5 rounded-full bg-muted-foreground/25" />
                  <span className="ml-2 font-mono text-xs text-muted-foreground">terminal</span>
                </div>
                <pre className="overflow-x-auto p-5 text-[12.5px] leading-relaxed sm:text-[13px]">
                  <code className="font-mono text-foreground">{DEV_SNIPPET}</code>
                </pre>
              </div>
            </div>
          </div>
        </section>

        <section id="architecture" className="scroll-mt-14 border-b border-border">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8 lg:py-20">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div className="max-w-xl">
                <h2 className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">Where a submission goes</h2>
                <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
                  Gateway, queue, every engine in parallel, then consensus. Engine states are live.
                </p>
              </div>
              <Link
                href="/architecture"
                className="hit-area inline-flex items-center text-sm font-medium underline decoration-mark decoration-2 underline-offset-4 hover:decoration-foreground"
              >
                Full architecture
              </Link>
            </div>
            <div className="mt-8">
              <LiveFlow compact />
            </div>
          </div>
        </section>

        <section className="border-b border-border" aria-labelledby="principles-heading">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8 lg:py-20">
            <h2 id="principles-heading" className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">
              What a verdict here means
            </h2>
            <ul className="mt-8 grid border-t border-border sm:grid-cols-2 lg:grid-cols-4">
              {PRINCIPLES.map((p) => (
                <li
                  key={p.title}
                  className="border-b border-border py-5 sm:px-5 sm:[&:nth-child(odd)]:border-r lg:border-r lg:last:border-r-0 lg:first:pl-0"
                >
                  <h3 className="text-sm font-medium">{p.title}</h3>
                  <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{p.text}</p>
                </li>
              ))}
            </ul>
          </div>
        </section>

        <section>
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6 lg:px-8 lg:py-16">
            <div className="mark-neon flex flex-col gap-6 rounded-lg bg-foreground px-5 py-8 text-background sm:px-8 sm:py-10 lg:flex-row lg:items-end lg:justify-between">
              <div className="max-w-xl">
                <h2 className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem]">
                  Check something now.
                </h2>
                <p className="mt-2 text-sm leading-relaxed text-background/70">
                  Free during the beta. Drop in a file or paste a link to get your answer.
                </p>
              </div>
              <div className="flex flex-col gap-3 sm:flex-row">
                <Link href="/dashboard">
                  <Button size="lg" variant="mark" className="w-full sm:w-auto">
                    Check a file or link
                  </Button>
                </Link>
                <Link href="/pricing">
                  <Button
                    size="lg"
                    variant="outline"
                    className="w-full border-background/25 bg-transparent text-background hover:bg-background/10 hover:text-background sm:w-auto"
                  >
                    Pricing
                  </Button>
                </Link>
              </div>
            </div>
          </div>
        </section>
      </main>

      <Footer tag="file · url · consensus" />
    </div>
  );
}
