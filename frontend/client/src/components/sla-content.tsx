/**
 * The service level agreement (verdyx.dev/sla). The uptime target matches
 * SLA_TARGET in backend/api-gateway/src/services/status.rs, which the status
 * page reports against; a test keeps them equal.
 */

/** Where support requests and credit claims go. */
export const SUPPORT_EMAIL = "support@verdyx.dev";

/** Date the current text took effect. Bump it whenever the wording changes. */
export const SLA_UPDATED = "28 November 2026";

/** Monthly uptime promised for the covered services, in percent. */
export const SLA_UPTIME = 99.9;

/** Service credits: below `below` percent monthly uptime, `credit` percent of that month's fee. */
export const SLA_CREDITS: { below: number; atLeast: number | null; credit: number }[] = [
  { below: 99.9, atLeast: 99.0, credit: 10 },
  { below: 99.0, atLeast: 95.0, credit: 25 },
  { below: 95.0, atLeast: null, credit: 50 },
];

/** First human reply, by severity and plan. */
export const SUPPORT_TIMES: { severity: string; meaning: string; enterprise: string; team: string }[] = [
  {
    severity: "Critical",
    meaning: "Verdyx is down, or scanning doesn't work for your team, with no workaround.",
    enterprise: "1 hour, any time",
    team: "Next business day",
  },
  {
    severity: "High",
    meaning: "An important feature doesn't work and there's no reasonable workaround.",
    enterprise: "4 business hours",
    team: "Next business day",
  },
  {
    severity: "Normal",
    meaning: "Questions, and problems that have a workaround.",
    enterprise: "1 business day",
    team: "2 business days",
  },
];

export const SLA_META = {
  title: "Service level agreement",
  description:
    "What Verdyx promises Enterprise customers: 99.9% monthly uptime for the API and scanning, how it's measured, service credits, and support response times.",
};

function SupportLink() {
  return <a href={`mailto:${SUPPORT_EMAIL}`}>{SUPPORT_EMAIL}</a>;
}

export function SlaIntro() {
  return (
    <>
      <p>
        This agreement applies to teams on the Enterprise plan. It sets how available Verdyx&apos;s API and scanning
        will be each month, how quickly we answer support requests, and what you get back if we fall short.
      </p>
    </>
  );
}

export function SlaContent() {
  return (
    <>
      <section>
        <h2>What&apos;s covered</h2>
        <ul>
          <li>
            <strong>The API</strong>: <code>api.verdyx.dev</code> and <code>verdyx.dev/api</code>, including sign-in
            and API keys.
          </li>
          <li>
            <strong>File and URL scanning</strong>: submitting files and web addresses and getting their results.
          </li>
        </ul>
        <p>
          Other parts of Verdyx, such as the website&apos;s pages, the bounty marketplace, and features marked beta,
          aren&apos;t covered. Neither are the Free and Team plans, though they run on the same systems.
        </p>
      </section>

      <section>
        <h2>Uptime</h2>
        <p>
          Each covered service will be available at least <strong>{SLA_UPTIME}%</strong> of every calendar month. That
          allows about 43 minutes of downtime in a 30-day month.
        </p>
      </section>

      <section>
        <h2>How uptime is measured</h2>
        <ul>
          <li>Verdyx checks each service every minute from its own servers.</li>
          <li>
            A service is down from the first of two failed checks in a row. One failed check on its own isn&apos;t
            counted, because a single request can fail for reasons that don&apos;t affect you.
          </li>
          <li>
            A minute with no check at all counts as down: if we can&apos;t check, the API isn&apos;t answering either.
          </li>
          <li>
            Monthly uptime is the share of the month&apos;s minutes in which the service was up. The results are public,
            minute by minute, on the <a href="/status">status page</a>, so you can follow them yourself.
          </li>
        </ul>
      </section>

      <section>
        <h2>What doesn&apos;t count as downtime</h2>
        <ul>
          <li>
            Scheduled maintenance announced on the status page at least 72 hours ahead, up to 4 hours a month. We
            schedule it outside 08:00–18:00 UTC on weekdays where we can.
          </li>
          <li>
            Problems caused by your own systems or network, by use that breaks the <a href="/terms">terms</a>, or by
            requests over your plan&apos;s limits or rate limits.
          </li>
          <li>An account suspended under the terms.</li>
          <li>
            Events outside our reasonable control, such as a wide internet outage or a natural disaster, as long as we
            take reasonable steps to limit their effect.
          </li>
        </ul>
      </section>

      <section>
        <h2>Service credits</h2>
        <p>If a covered service misses the target in a month, you get a credit on that month&apos;s Verdyx fee:</p>
        <table>
          <thead>
            <tr>
              <th scope="col">Monthly uptime</th>
              <th scope="col">Credit</th>
            </tr>
          </thead>
          <tbody>
            {SLA_CREDITS.map((c) => (
              <tr key={c.below}>
                <td>
                  {c.atLeast === null ? `Below ${c.below.toFixed(1)}%` : `${c.atLeast.toFixed(1)}% to below ${c.below.toFixed(1)}%`}
                </td>
                <td>{c.credit}%</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p>
          Credits are taken off your next invoice. If more than one covered service misses in the same month, the
          larger credit applies, and credits for a month never exceed 50% of that month&apos;s fee. Credits are the only
          remedy for missed uptime.
        </p>
      </section>

      <section>
        <h2>Claiming a credit</h2>
        <p>
          Email <SupportLink /> within 30 days after the end of the month, with your team&apos;s name and the dates and
          times affected. We check the claim against the status page&apos;s records and answer within 10 business days.
        </p>
      </section>

      <section>
        <h2>Support</h2>
        <p>
          Write to <SupportLink />. These are the longest times until a person replies, not until the problem is
          fixed. Business hours are 09:00–17:00 UTC, Monday to Friday, except public holidays. Free plan support is
          best effort.
        </p>
        <table>
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Meaning</th>
              <th scope="col">Enterprise</th>
              <th scope="col">Team</th>
            </tr>
          </thead>
          <tbody>
            {SUPPORT_TIMES.map((s) => (
              <tr key={s.severity}>
                <td>{s.severity}</td>
                <td>{s.meaning}</td>
                <td>{s.enterprise}</td>
                <td>{s.team}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <h2>Keeping you informed</h2>
        <p>
          When we confirm an outage of a covered service, we post it on the <a href="/status">status page</a> within 30
          minutes and update it until it&apos;s resolved. For major outages, Enterprise customers get a written summary
          of what happened and what we&apos;re changing within 5 business days.
        </p>
      </section>

      <section>
        <h2>Changes</h2>
        <p>
          We may change this agreement with 30 days&apos; notice. A change never reduces what we promise during a term
          you&apos;ve already paid for. Questions: <SupportLink />.
        </p>
      </section>
    </>
  );
}
