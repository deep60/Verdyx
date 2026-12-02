// Billing: buying the Team plan through Stripe. The gateway's side is
// backend/api-gateway/src/services/billing.rs.

export type BillingInterval = "month" | "year";

/** The Team plan's prices, in US dollars. They must match the Stripe prices
 * in STRIPE_PRICE_TEAM_MONTHLY and STRIPE_PRICE_TEAM_YEARLY. */
export const TEAM_PRICE: Record<BillingInterval, number> = { month: 99, year: 990 };

/** What a year costs less than twelve months. */
export const YEARLY_SAVING = TEAM_PRICE.month * 12 - TEAM_PRICE.year;

export const SALES_EMAIL = "support@verdyx.dev";
export const SALES_MAILTO = `mailto:${SALES_EMAIL}?subject=${encodeURIComponent("Verdyx Enterprise")}`;

export interface BillingConfig {
  enabled: boolean;
  intervals: BillingInterval[];
  trialDays: number;
}

export interface TeamBilling extends BillingConfig {
  plan: "free" | "team" | "enterprise";
  status: string | null;
  interval: BillingInterval | null;
  periodEnd: string | null;
  trialEnd: string | null;
  cancelAtPeriodEnd: boolean;
  hasCustomer: boolean;
  subscribed: boolean;
  canManage: boolean;
}

export const usd = (n: number) => `$${n.toLocaleString("en-US")}`;

export const priceLabel = (i: BillingInterval) =>
  i === "month" ? `${usd(TEAM_PRICE.month)} a month` : `${usd(TEAM_PRICE.year)} a year`;

/** "14 December 2026". */
export function longDate(iso: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? ""
    : d.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
}

export type BillingTone = "ok" | "warning" | "danger";

/** One sentence on where the team's subscription stands, or null with none. */
export function subscriptionState(b: TeamBilling): { text: string; tone: BillingTone } | null {
  if (!b.status || !b.subscribed) return null;
  const price = b.interval ? priceLabel(b.interval) : "";
  if (b.status === "past_due") {
    return {
      text: "The last payment didn't go through. Update the card in Manage billing, or the team will go back to Free when Stripe stops retrying.",
      tone: "danger",
    };
  }
  if (b.status === "trialing") {
    return b.cancelAtPeriodEnd
      ? { text: `Free trial until ${longDate(b.trialEnd)}. It won't continue after that, and the team goes back to Free.`, tone: "warning" }
      : { text: `Free trial until ${longDate(b.trialEnd)}. Then ${price}, unless you cancel before.`, tone: "ok" };
  }
  return b.cancelAtPeriodEnd
    ? { text: `Cancelled. The team stays on Team until ${longDate(b.periodEnd)}, then goes back to Free.`, tone: "warning" }
    : { text: `${price}, renews on ${longDate(b.periodEnd)}.`, tone: "ok" };
}
