import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Navigation } from "@/components/navigation";
import { Footer } from "@/components/footer";
import { Check } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Link } from "wouter";
import { SEO } from "@/components/seo";
import { PRICING_META } from "@/lib/page-meta";
import { COMPARISON, PLANS } from "@/lib/plans";
import { ENTERPRISE_POINTS, FREE_POINTS, INCLUDED, PRICING_FAQ, TEAM_POINTS } from "@/lib/pricing-content";
import {
  SALES_MAILTO,
  TEAM_PRICE,
  YEARLY_SAVING,
  usd,
  type BillingConfig,
  type BillingInterval,
} from "@/lib/billing";

function Points({ items }: { items: string[] }) {
  return (
    <ul className="mt-6 flex-grow space-y-3">
      {items.map((p) => (
        <li key={p} className="flex items-start gap-3">
          <Check className="mt-0.5 h-4 w-4 shrink-0 text-primary" aria-hidden />
          <span className="text-sm text-foreground/90">{p}</span>
        </li>
      ))}
    </ul>
  );
}

export function PricingView({ billing }: { billing?: BillingConfig }) {
  const [period, setPeriod] = useState<BillingInterval>("month");
  const selfServe = billing?.enabled === true;
  const intervals = selfServe && billing.intervals.length ? billing.intervals : (["month", "year"] as BillingInterval[]);
  const shown = intervals.includes(period) ? period : intervals[0];
  const trialDays = billing?.trialDays ?? 0;

  return (
    <>
      <div className="mb-12 max-w-2xl animate-fade-up">
        <p className="inline-flex items-center gap-2 font-mono text-[11px] uppercase tracking-[0.2em] text-muted-foreground">
          <span className="h-2 w-2 rounded-full bg-mark" aria-hidden />
          Pricing
        </p>
        <h1 className="mt-3 font-display text-4xl font-medium leading-[1.02] tracking-[-0.045em] text-foreground sm:text-6xl">
          Free to start. Team when you scan every day.
        </h1>
        <p className="mt-3 text-base leading-relaxed text-muted-foreground">
          Every plan runs every engine. Paid plans raise the limits for a whole team.
        </p>
      </div>

      {intervals.length > 1 && (
        <div role="radiogroup" aria-label="Billing period" className="mb-6 inline-flex border border-border">
          {intervals.map((i) => (
            <button
              key={i}
              type="button"
              role="radio"
              aria-checked={shown === i}
              onClick={() => setPeriod(i)}
              className={`px-4 py-2 text-sm ${shown === i ? "bg-muted font-medium text-foreground" : "text-muted-foreground"}`}
            >
              {i === "month" ? "Monthly" : `Yearly, save ${usd(YEARLY_SAVING)}`}
            </button>
          ))}
        </div>
      )}

      <div className="grid animate-fade-up gap-6 [animation-delay:120ms] lg:grid-cols-3">
        <section className="flex flex-col rounded-lg border border-border p-6" aria-labelledby="free-heading">
          <h2 id="free-heading" className="text-xl font-medium tracking-[-0.03em] text-foreground">
            Free
          </h2>
          <p className="mt-1 text-sm">For trying Verdyx and occasional scans.</p>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="font-display text-5xl font-medium tracking-[-0.04em] text-foreground">$0</span>
          </div>
          <Points items={FREE_POINTS} />
          <Link href="/register">
            <Button variant="outline" className="mt-8 h-11 w-full">
              Create a free account
            </Button>
          </Link>
        </section>

        <section
          className="flex flex-col rounded-lg border-2 border-primary/60 bg-card p-6 shadow-sm"
          aria-labelledby="team-heading"
          data-testid="team-card"
        >
          <h2 id="team-heading" className="text-xl font-medium tracking-[-0.03em] text-foreground">
            Team
          </h2>
          <p className="mt-1 text-sm">For security teams scanning every day.</p>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="font-display text-5xl font-medium tracking-[-0.04em] text-foreground" data-testid="team-price">
              {usd(TEAM_PRICE[shown])}
            </span>
            <span className="font-mono text-sm">{shown === "month" ? "/month per team" : "/year per team"}</span>
          </div>
          <Points items={TEAM_POINTS} />
          {selfServe ? (
            <>
              <Link href="/teams?upgrade=team">
                <Button variant="mark" className="mt-8 h-11 w-full">
                  {trialDays > 0 ? `Start ${trialDays}-day free trial` : "Upgrade a team"}
                </Button>
              </Link>
              <p className="mt-2 text-center text-xs">
                {trialDays > 0 ? "Card required, cancel any time before it ends." : "Cancel any time."}
              </p>
            </>
          ) : (
            <a href={SALES_MAILTO}>
              <Button variant="mark" className="mt-8 h-11 w-full">
                Contact us
              </Button>
            </a>
          )}
        </section>

        <section className="flex flex-col rounded-lg border border-border p-6" aria-labelledby="enterprise-heading">
          <h2 id="enterprise-heading" className="text-xl font-medium tracking-[-0.03em] text-foreground">
            Enterprise
          </h2>
          <p className="mt-1 text-sm">For organisations that need guarantees.</p>
          <div className="mt-4 flex items-baseline gap-2">
            <span className="font-display text-5xl font-medium tracking-[-0.04em] text-foreground">Custom</span>
          </div>
          <Points items={ENTERPRISE_POINTS} />
          <a href={SALES_MAILTO}>
            <Button variant="outline" className="mt-8 h-11 w-full">
              Contact sales
            </Button>
          </a>
        </section>
      </div>

      <section className="mt-16 border-t border-border pt-12" aria-labelledby="plans-heading">
        <h2 id="plans-heading" className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem] text-foreground">
          Compare plans
        </h2>
        <p className="mt-2 max-w-2xl text-sm leading-relaxed">
          A plan belongs to a team. Each member gets the plan&apos;s per-person limits for all their scans.
        </p>
        <div className="mt-6 overflow-x-auto">
          <table className="w-full min-w-[560px] text-left text-sm" data-testid="plan-table">
            <thead>
              <tr className="border-b border-border">
                <th className="py-3 pr-4 font-normal" scope="col">
                  <span className="sr-only">Limit</span>
                </th>
                {PLANS.map((p) => (
                  <th key={p.id} scope="col" className="py-3 pr-4 align-bottom">
                    <span className="block text-base font-medium text-foreground">{p.name}</span>
                    <span className="block font-mono text-xs">{p.price}</span>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {COMPARISON.map((row) => (
                <tr key={row.label} className="border-b border-border">
                  <th scope="row" className="py-2.5 pr-4 font-normal">
                    {row.label}
                  </th>
                  {PLANS.map((p) => (
                    <td key={p.id} className="py-2.5 pr-4 font-mono text-foreground">
                      {row.value(p.limits)}
                    </td>
                  ))}
                </tr>
              ))}
              <tr className="border-b border-border">
                <th scope="row" className="py-2.5 pr-4 font-normal">
                  Uptime SLA
                </th>
                <td className="py-2.5 pr-4 font-mono text-foreground">No</td>
                <td className="py-2.5 pr-4 font-mono text-foreground">No</td>
                <td className="py-2.5 pr-4 font-mono text-foreground">
                  <a href="/sla" className="underline underline-offset-4">
                    99.9%
                  </a>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
        <p className="mt-3 text-xs leading-relaxed">
          A team over its monthly scans gets HTTP 429 until the 1st of the next month (UTC). Prices are in US dollars;
          tax may be added where it applies.
        </p>
      </section>

      <section className="mt-16 border-t border-border pt-12" aria-labelledby="included-heading">
        <h2 id="included-heading" className="text-2xl font-medium leading-[1.1] tracking-[-0.035em] sm:text-3xl lg:text-[2.5rem] text-foreground">
          In every plan
        </h2>
        <Points items={INCLUDED} />
      </section>

      <section className="mt-16 grid gap-8 border-t border-border pt-12 sm:grid-cols-2 lg:grid-cols-3" aria-label="Questions">
        {PRICING_FAQ.map((f) => (
          <div key={f.q}>
            <h2 className="text-base font-medium text-foreground">{f.q}</h2>
            <p className="mt-2 text-sm leading-relaxed">{f.a}</p>
          </div>
        ))}
      </section>
    </>
  );
}

export default function Pricing() {
  const { data } = useQuery<BillingConfig>({ queryKey: ["/api/billing/config"], retry: 1, staleTime: 5 * 60_000 });
  return (
    <div className="min-h-screen bg-background text-muted-foreground font-sans selection:bg-primary/30">
      <SEO title={PRICING_META.title} description={PRICING_META.description} path={PRICING_META.path} />
      <Navigation />
      <main id="main-content" tabIndex={-1} className="pb-20 pt-12 sm:pt-16">
        <div className="mx-auto max-w-5xl px-4 sm:px-6 lg:px-8">
          <PricingView billing={data} />
        </div>
      </main>
      <Footer tag="pricing" />
    </div>
  );
}
