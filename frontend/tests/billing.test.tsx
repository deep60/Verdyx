import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { TeamBilling } from "@/components/team-billing";
import { PricingView } from "@/pages/pricing";
import { PLANS } from "@/lib/plans";
import { TEAM_PRICE, YEARLY_SAVING, longDate, subscriptionState, type TeamBilling as Billing } from "@/lib/billing";

const billing = (over: Partial<Billing> = {}): Billing => ({
  enabled: true,
  intervals: ["month", "year"],
  trialDays: 14,
  plan: "free",
  status: null,
  interval: null,
  periodEnd: null,
  trialEnd: null,
  cancelAtPeriodEnd: false,
  hasCustomer: false,
  subscribed: false,
  canManage: true,
  ...over,
});

const render = (data: Billing) => {
  const client = new QueryClient();
  client.setQueryData(["/api/orgs/t1/billing"], data);
  return renderToStaticMarkup(
    <QueryClientProvider client={client}>
      <TeamBilling teamId="t1" />
    </QueryClientProvider>,
  );
};

describe("billing", () => {
  it("prices Team the same everywhere", () => {
    expect(TEAM_PRICE).toEqual({ month: 99, year: 990 });
    expect(YEARLY_SAVING).toBe(198);
    expect(PLANS.find((p) => p.id === "team")?.price).toBe("$99/month");
    expect(longDate("2026-12-16T10:00:00Z")).toBe("16 December 2026");
    expect(longDate(null)).toBe("");
  });

  it("says where a subscription stands", () => {
    expect(subscriptionState(billing())).toBeNull();
    const sub = (over: Partial<Billing>) => subscriptionState(billing({ plan: "team", subscribed: true, interval: "month", ...over }));
    expect(sub({ status: "trialing", trialEnd: "2026-12-16T00:00:00Z" })).toEqual({
      text: "Free trial until 16 December 2026. Then $99 a month, unless you cancel before.",
      tone: "ok",
    });
    expect(sub({ status: "trialing", trialEnd: "2026-12-16T00:00:00Z", cancelAtPeriodEnd: true })?.tone).toBe("warning");
    expect(sub({ status: "active", interval: "year", periodEnd: "2027-12-02T00:00:00Z" })?.text).toBe(
      "$990 a year, renews on 2 December 2027.",
    );
    expect(sub({ status: "active", periodEnd: "2027-01-02T00:00:00Z", cancelAtPeriodEnd: true })?.text).toContain(
      "stays on Team until 2 January 2027",
    );
    expect(sub({ status: "past_due" })?.tone).toBe("danger");
    // Canceled isn't a subscription any more.
    expect(subscriptionState(billing({ status: "canceled", subscribed: false }))).toBeNull();
  });
});

describe("a team's billing", () => {
  it("offers the trial to an owner of a Free team", () => {
    const html = render(billing());
    expect(html).toContain('data-testid="billing-upgrade"');
    expect(html).toContain("Start 14-day free trial");
    expect(html).toContain("Yearly (save $198)");
    expect(html).not.toContain("Manage billing");
  });

  it("offers a plain upgrade once the trial was used, and the portal for past invoices", () => {
    const html = render(billing({ trialDays: 0, hasCustomer: true, intervals: ["month"] }));
    expect(html).toContain("Upgrade to Team: $99 a month");
    expect(html).not.toContain("Yearly");
    expect(html).toContain("Manage billing");
  });

  it("shows the subscription and Manage billing to a manager", () => {
    const html = render(
      billing({ plan: "team", status: "active", subscribed: true, interval: "month", periodEnd: "2027-01-02T00:00:00Z", hasCustomer: true }),
    );
    expect(html).toContain("$99 a month, renews on 2 January 2027.");
    expect(html).toContain("Manage billing");
    expect(html).not.toContain("free trial");
  });

  it("doesn't let members buy or manage", () => {
    expect(render(billing({ canManage: false }))).toContain("An owner or admin of the team can upgrade it");
    const html = render(billing({ canManage: false, plan: "team", status: "active", subscribed: true, hasCustomer: true }));
    expect(html).not.toContain("Manage billing");
  });

  it("points to us when checkout is off, and for Enterprise", () => {
    expect(render(billing({ enabled: false, intervals: [], trialDays: 0 }))).toContain("Contact us");
    expect(render(billing({ plan: "enterprise" }))).toContain("Enterprise is billed by invoice");
    expect(render(billing({ plan: "team" }))).toContain("arranged with Verdyx");
  });
});

describe("the pricing page", () => {
  const page = (b?: Parameters<typeof PricingView>[0]["billing"]) => renderToStaticMarkup(<PricingView billing={b} />);

  it("sends people to a trial when checkout is open", () => {
    const html = page({ enabled: true, intervals: ["month", "year"], trialDays: 14 });
    expect(html).toContain("Start 14-day free trial");
    expect(html).toContain('href="/teams?upgrade=team"');
    expect(html).toMatch(/data-testid="team-price"[^>]*>\$99</);
    expect(html).toContain("Yearly, save $198");
  });

  it("asks people to contact us when it isn't", () => {
    for (const b of [undefined, { enabled: false, intervals: [], trialDays: 0 }]) {
      const html = page(b);
      expect(html).not.toContain("free trial</button>");
      expect(html).toContain("mailto:support@verdyx.dev");
      expect(html).not.toContain("/teams?upgrade=team");
    }
  });
});
