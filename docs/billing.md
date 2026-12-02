# Billing

Teams buy the **Team** plan themselves through Stripe:
- $99 a month or $990 a year, per team
- a 14-day free trial the first time, with a card required

**Enterprise** is sold by agreement and invoiced. A Verdyx administrator sets the plan in the admin console.

Code:
- gateway: `backend/api-gateway/src/services/billing.rs`, `src/handlers/billing.rs`
- website: `frontend/client/src/lib/billing.ts`, `components/team-billing.tsx`, `pages/pricing.tsx`

## How it works

1. **Upgrade:** an owner or admin opens the team's **Plan and settings** and picks monthly or yearly. The gateway:
   - creates a Stripe customer for the team (once)
   - creates a Checkout page and sends them to it
   - Stripe takes the card. Verdyx never sees card numbers.
2. **Webhooks:** Stripe calls `POST /api/v1/billing/webhook`. The gateway:
   - checks the signature
   - reads the subscription back from Stripe instead of trusting the event
   - copies its state to the team

   Events that arrive late, twice or out of order give the same result.
3. **The plan follows the subscription:**

   | Subscription | Plan |
   |---|---|
   | trialing, active | Team |
   | past due (Stripe is retrying the card) | Team |
   | canceled, unpaid, paused, incomplete | Free |
   | anything, on a team an admin set to Enterprise | Enterprise (never changed by Stripe) |

4. **Manage billing** opens Stripe's customer portal. There, people change the card, see invoices, switch between monthly and yearly, or cancel. A cancellation runs to the end of the paid period.
5. **Team deletion:**
   - A team can't be deleted while it's paying; the owner cancels first.
   - A team deleted along with its last member's account has its subscription cancelled at once.

Every change is in the audit log: `billing.checkout_started` and `billing.subscription_changed`.

**Billing is off** until the Stripe settings below are set. The routes then answer 503, and the website shows "Contact us".

## Setting up Stripe

Do this in **test mode** first (the toggle at the top of the Stripe dashboard). Everything works the same with test keys, and no money moves.

### 1. Create the product and its two prices

**Product catalog → Add product:**
- Name: `Verdyx Team`
- Price 1: recurring, $99.00 USD, monthly
- Price 2: recurring, $990.00 USD, yearly

Copy each price's id (`price_…`).

The website shows $99 and $990 from `TEAM_PRICE` in `lib/billing.ts`. If you change the prices in Stripe, change them there too.

### 2. Create the API key

**Developers → API keys → Create restricted key** with **Write** on:
- Customers
- Checkout Sessions
- Customer portal
- Subscriptions

Add **Read** on Prices and Products. Everything else can stay None. A restricted key can do less damage if it leaks than the full secret key.

### 3. Create the webhook

**Developers → Webhooks → Add endpoint:**
- URL: `https://api.verdyx.dev/api/v1/billing/webhook`
- Events:
  - `checkout.session.completed`
  - `customer.subscription.created`
  - `customer.subscription.updated`
  - `customer.subscription.deleted`
  - `customer.subscription.paused`
  - `customer.subscription.resumed`

Copy the endpoint's signing value (`whsec_…`).

### 4. Set up the customer portal

**Settings → Billing → Customer portal:**
- Turn on: update payment method, view invoice history, cancel subscriptions (at the end of the billing period).
- Subscription updates: allow switching, and add the Verdyx Team product with both prices.
- Business information: the support address, support@verdyx.dev, and links to verdyx.dev/terms and verdyx.dev/privacy.

### 5. Retries and emails

**Settings → Billing → Subscriptions and emails:**
- Smart Retries on.
- When all retries fail: **cancel the subscription**. The team then goes back to Free.
- Emails on:
  - successful payments
  - failed payments
  - a reminder 7 days before a trial ends
  - upcoming renewals

### 6. Turn it on

Add the values to the VM's `.env`:

```
STRIPE_SECRET_KEY=rk_test_...
STRIPE_WEBHOOK_SECRET=whsec_...
STRIPE_PRICE_TEAM_MONTHLY=price_...
STRIPE_PRICE_TEAM_YEARLY=price_...
BILLING_TRIAL_DAYS=14
```

Then restart the gateways one at a time, so the API stays up:

```bash
sudo docker compose -f docker-compose.gcp.yml up -d --no-deps --force-recreate api-gateway
sudo docker compose -f docker-compose.gcp.yml up -d --no-deps --force-recreate api-gateway-2
```

Check: `curl -s https://api.verdyx.dev/api/v1/billing/config` says `"enabled": true`.

### 7. Try it

1. Make a test team and open **Plan and settings → Start 14-day free trial**.
2. Pay with card `4242 4242 4242 4242`, any future date, any CVC.
3. Within seconds the team is on Team, with "Free trial until …".
4. **Manage billing → Cancel**: the page says it stays on Team until the trial's end.
5. To see a failed payment, use card `4000 0000 0000 0341`.

In the Stripe dashboard, **Developers → Webhooks → your endpoint** shows each delivery and Verdyx's answer.

### 8. Going live

Do steps 1–5 again in live mode, which has separate products, keys and webhooks. Then put the live values in `.env` and restart the gateways the same way. Stripe has to activate the account first: business details and a bank account.

## Tax

Prices are charged as set. Stripe Tax isn't on. If you need to charge VAT, GST or sales tax, turn on Stripe Tax and add `automatic_tax[enabled]=true` to `checkout_form` in `billing.rs`. That's a one-line change, but check the registration rules for where your customers are first.

## Admin notes

- An administrator can still set a team's plan by hand, for invoiced Team or Enterprise customers.
- A team paying through Stripe follows its subscription, so setting it to Free by hand doesn't stick. Cancel the subscription in Stripe instead.
- Setting a paying team to Enterprise does stick. Cancel its Stripe subscription so it isn't charged twice.
