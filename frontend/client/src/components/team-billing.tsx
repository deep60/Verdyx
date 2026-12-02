import { useEffect, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Link } from "wouter";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import {
  SALES_EMAIL,
  SALES_MAILTO,
  TEAM_PRICE,
  YEARLY_SAVING,
  longDate,
  priceLabel,
  subscriptionState,
  usd,
  type BillingInterval,
  type TeamBilling as Billing,
} from "@/lib/billing";

const toneClass = { ok: "text-foreground", warning: "text-amber-500", danger: "text-red-500" } as const;

/** Where the browser goes; replaced in tests. */
export const navigate = { to: (url: string) => window.location.assign(url) };

function returnedFromCheckout(): boolean {
  try {
    return new URLSearchParams(window.location.search).get("billing") === "success";
  } catch {
    return false;
  }
}

function IntervalChoice({
  intervals,
  value,
  onChange,
}: {
  intervals: BillingInterval[];
  value: BillingInterval;
  onChange: (i: BillingInterval) => void;
}) {
  if (intervals.length < 2) return null;
  return (
    <div role="radiogroup" aria-label="Billing period" className="inline-flex border border-border">
      {intervals.map((i) => (
        <button
          key={i}
          type="button"
          role="radio"
          aria-checked={value === i}
          onClick={() => onChange(i)}
          className={`px-3 py-1.5 text-sm ${value === i ? "bg-muted font-medium text-foreground" : "text-muted-foreground"}`}
        >
          {i === "month" ? "Monthly" : `Yearly (save ${usd(YEARLY_SAVING)})`}
        </button>
      ))}
    </div>
  );
}

/** Buying the Team plan, and managing the subscription, for a team. */
export function TeamBilling({ teamId }: { teamId: string }) {
  const { toast } = useToast();
  const [waiting, setWaiting] = useState(returnedFromCheckout);
  useEffect(() => {
    if (!waiting) return;
    // Once is enough: a reload later shouldn't wait again.
    const url = new URL(window.location.href);
    url.searchParams.delete("billing");
    window.history.replaceState(null, "", url.pathname + url.search + url.hash);
    const t = window.setTimeout(() => setWaiting(false), 60_000);
    return () => window.clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const { data, isLoading, isError } = useQuery<Billing>({
    queryKey: [`/api/orgs/${teamId}/billing`],
    // Back from Checkout: Stripe's webhook usually lands within seconds.
    refetchInterval: (q) => (waiting && !q.state.data?.subscribed ? 3000 : false),
  });
  const [period, setPeriod] = useState<BillingInterval>("month");

  useEffect(() => {
    if (data?.intervals.length && !data.intervals.includes(period)) setPeriod(data.intervals[0]);
  }, [data, period]);

  const go = useMutation({
    mutationFn: async (path: "checkout" | "portal") => {
      const res = await apiRequest(
        "POST",
        `/api/orgs/${teamId}/billing/${path}`,
        path === "checkout" ? { interval: period } : undefined,
      );
      return (await res.json()) as { url: string };
    },
    onSuccess: ({ url }) => navigate.to(url),
    onError: (e: Error) =>
      toast({ title: "Couldn't open billing", description: e.message.replace(/^\d+:\s*/, ""), variant: "destructive" }),
  });

  if (isLoading) return null;
  if (isError || !data) return <p className="text-sm text-muted-foreground">Billing isn&apos;t available right now.</p>;

  const state = subscriptionState(data);
  const manage = data.canManage && data.hasCustomer && data.enabled && (
    <Button variant="outline" size="sm" disabled={go.isPending} onClick={() => go.mutate("portal")}>
      Manage billing
    </Button>
  );

  let body: React.ReactNode;
  if (data.plan === "enterprise") {
    body = (
      <p className="text-sm">
        Enterprise is billed by invoice. For changes, write to{" "}
        <a href={SALES_MAILTO} className="text-primary hover:underline">
          {SALES_EMAIL}
        </a>
        .
      </p>
    );
  } else if (state) {
    body = (
      <div className="space-y-3">
        <p className={`text-sm ${toneClass[state.tone]}`} data-testid="billing-state">
          {state.text}
        </p>
        {manage}
        {data.canManage && <p className="text-xs text-muted-foreground">Change the card, see invoices, switch between monthly and yearly, or cancel.</p>}
      </div>
    );
  } else if (data.plan === "team") {
    body = <p className="text-sm">This team&apos;s Team plan was arranged with Verdyx.</p>;
  } else if (waiting) {
    body = <p className="text-sm" data-testid="billing-waiting">Thanks! Your payment is being confirmed. This takes a few seconds.</p>;
  } else if (!data.enabled) {
    body = (
      <p className="text-sm">
        Want more scans and members?{" "}
        <a href={SALES_MAILTO} className="text-primary hover:underline">
          Contact us
        </a>{" "}
        to move this team to Team or Enterprise.
      </p>
    );
  } else if (!data.canManage) {
    body = <p className="text-sm">An owner or admin of the team can upgrade it to Team.</p>;
  } else {
    const trial = data.trialDays > 0;
    const firstCharge = new Date(Date.now() + data.trialDays * 86_400_000).toISOString();
    body = (
      <div className="space-y-3" data-testid="billing-upgrade">
        <p className="text-sm">
          Team gives this team 50,000 scans a month, 60 scans a minute per person and room for 200 members, for{" "}
          {usd(TEAM_PRICE.month)} a month or {usd(TEAM_PRICE.year)} a year.{" "}
          <Link href="/pricing" className="text-primary hover:underline">
            Compare plans
          </Link>
        </p>
        <IntervalChoice intervals={data.intervals} value={period} onChange={setPeriod} />
        <div>
          <Button variant="mark" disabled={go.isPending} onClick={() => go.mutate("checkout")}>
            {trial ? `Start ${data.trialDays}-day free trial` : `Upgrade to Team: ${priceLabel(period)}`}
          </Button>
        </div>
        <p className="text-xs text-muted-foreground">
          {trial
            ? `You'll add a card on Stripe's page. Nothing is charged until ${longDate(firstCharge)}, and you can cancel before then.`
            : "You'll pay on Stripe's page. Cancel any time; the plan runs to the end of the period you paid for."}
        </p>
        {manage}
      </div>
    );
  }

  return (
    <section className="space-y-3" aria-labelledby="team-billing-heading" data-testid="team-billing">
      <h3 id="team-billing-heading" className="text-sm font-medium">
        Billing
      </h3>
      {body}
    </section>
  );
}
