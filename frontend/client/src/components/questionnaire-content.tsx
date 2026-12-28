/** The security questionnaire (verdyx.dev/security-questionnaire). The answers are in lib/questionnaire.ts. */
import { LEGAL_CONTACT_EMAIL } from "@/components/legal-content";
import { ANSWERS, CAIQ_DOMAINS } from "@/lib/questionnaire";

/** Date the answers were last checked. Bump it whenever one changes. */
export const QUESTIONNAIRE_UPDATED = "28 December 2026";

export const QUESTIONNAIRE_META = {
  title: "Security questionnaire",
  description:
    "Verdyx's answers to the questions security reviewers ask, across the 17 areas the CAIQ covers: audits, encryption, backups, access, incidents, suppliers and more, including what isn't in place.",
};

export function QuestionnaireIntro() {
  return (
    <p>
      Short answers for security and vendor reviews, including where the answer is no. They follow the 17 areas of the
      Cloud Security Alliance&apos;s CAIQ, in our own words; this isn&apos;t the official CAIQ form. If you need that
      form or your own filled in, write to <a href={`mailto:${LEGAL_CONTACT_EMAIL}`}>{LEGAL_CONTACT_EMAIL}</a>.
    </p>
  );
}

export function QuestionnaireContent() {
  return (
    <>
      {CAIQ_DOMAINS.map((d) => (
        <section key={d.id}>
          <h2>
            {d.name} <span className="font-mono text-xs font-normal text-muted-foreground">{d.id}</span>
          </h2>
          <dl className="space-y-4">
            {ANSWERS.filter((a) => a.domain === d.id).map((a) => (
              <div key={a.q} className="break-inside-avoid border-t border-border pt-3">
                <dt className="text-foreground">{a.q}</dt>
                <dd className="mt-1">
                  <strong>{a.answer}.</strong> {a.detail}
                </dd>
              </div>
            ))}
          </dl>
        </section>
      ))}
      <section>
        <h2>Related pages</h2>
        <p>
          <a href="/trust">Trust and security</a>, <a href="/dpa">data processing agreement</a>,{" "}
          <a href="/subprocessors">subprocessors</a>, <a href="/privacy">privacy policy</a>,{" "}
          <a href="/sla">service level agreement</a> and <a href="/status">status</a>.
        </p>
      </section>
    </>
  );
}
