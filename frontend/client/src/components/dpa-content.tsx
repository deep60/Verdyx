/**
 * The data processing agreement (verdyx.dev/dpa): what a customer signs so
 * Verdyx may handle personal data for them. It follows GDPR Article 28(3)
 * point by point, and attaches the EU's standard contractual clauses because
 * the servers are in India, which has no EU adequacy decision.
 *
 * Verdyx is run by an individual, not a company. Their name and address are
 * blanks in the signature block, filled in when signing, not published here.
 *
 * This is a contract: have a lawyer check any change to its meaning.
 */
import { LEGAL_CONTACT_EMAIL } from "@/components/legal-content";
import { RETENTION } from "@/components/trust-content";
import { servicesIn } from "@/lib/subprocessors";

/** Date the current text took effect. Bump it whenever the wording changes. */
export const DPA_UPDATED = "28 December 2026";

/** The numbers promised in the agreement. */
export const DPA_TERMS = {
  /** Hours to report a personal data breach after becoming aware of it. */
  breachHours: 48,
  /** Days of notice before a new subprocessor starts. */
  noticeDays: 30,
  /** Days to delete the customer's data after the service ends. */
  deletionDays: 30,
  /** Audits a customer may ask for per year without a special reason. */
  auditsPerYear: 1,
};

export const DPA_META = {
  title: "Data processing agreement",
  description:
    "The agreement Verdyx signs with customers under GDPR Article 28: what we do with your personal data, security, subprocessors, breach notice within 48 hours, deletion, audits and the EU standard contractual clauses.",
};

function ContactLink() {
  return <a href={`mailto:${LEGAL_CONTACT_EMAIL}`}>{LEGAL_CONTACT_EMAIL}</a>;
}

function SignatureColumn({ party, fields }: { party: string; fields: string[] }) {
  return (
    <div>
      <p>
        <strong>{party}</strong>
      </p>
      {fields.map((f) => (
        <p key={f} className="!mt-8 border-t border-border pt-1">
          {f}
        </p>
      ))}
    </div>
  );
}

export function DpaIntro() {
  return (
    <>
      <p>
        If you use Verdyx for your organisation and personal data is involved, data protection law asks for a written
        agreement between us. This is ours.
      </p>
      <p className="mt-3">
        <strong className="text-foreground">To sign it:</strong> print this page or save it as a PDF, fill in the
        signature block at the end, and send it to <ContactLink />. We check it, sign it and send it back. It applies
        once both sides have signed; until then this page is for information only.
      </p>
    </>
  );
}

export function DpaContent() {
  return (
    <>
      <section>
        <h2>1. Who and what this covers</h2>
        <p>
          This agreement is between the customer named in the signature block (&ldquo;Customer&rdquo;) and the person who
          runs Verdyx, named there too (&ldquo;Verdyx&rdquo;). It adds to the <a href="/terms">terms of service</a> and
          any order or service level agreement between them (the &ldquo;main agreement&rdquo;).
        </p>
        <ul>
          <li>
            <strong>Customer Data</strong> means personal data that Verdyx handles for Customer when providing the
            service, as described in Annex I.
          </li>
          <li>
            <strong>Data protection law</strong> means the EU General Data Protection Regulation (GDPR), the UK GDPR and
            Data Protection Act 2018, and any other privacy law that applies to Customer Data.
          </li>
          <li>
            <strong>EU Clauses</strong> means the standard contractual clauses in the annex to European Commission
            Implementing Decision (EU) 2021/914.
          </li>
          <li>
            &ldquo;Controller&rdquo;, &ldquo;processor&rdquo;, &ldquo;personal data&rdquo;, &ldquo;processing&rdquo; and
            &ldquo;personal data breach&rdquo; mean what they mean in the GDPR.
          </li>
        </ul>
        <p>
          Customer is the controller of Customer Data and Verdyx is its processor. If Customer handles the data for
          someone else, Customer is that person&apos;s processor and Verdyx is its subprocessor.
        </p>
        <p>
          Verdyx is a controller, not a processor, for the data it needs to run its own business: account sign-in and
          contact details, the activity log, billing, and keeping the service secure and free of abuse. The <a href="/privacy">privacy policy</a> covers that.
        </p>
      </section>

      <section>
        <h2>2. Customer&apos;s instructions</h2>
        <p>
          Verdyx processes Customer Data only on Customer&apos;s documented instructions, including for transfers to
          another country, unless a law that applies to Verdyx requires otherwise. In that case Verdyx tells Customer
          first, unless the law forbids it.
        </p>
        <p>
          The instructions are this agreement, the main agreement, and what Customer&apos;s users do in the service. That
          includes submitting a scan, and choices such as sharing a report by link, attaching a bounty, connecting
          another service, or allowing files to be uploaded to VirusTotal.
        </p>
        <p>
          Verdyx tells Customer immediately if it believes an instruction breaks data protection law, and may pause that
          instruction until Customer confirms or changes it.
        </p>
        <p>
          Verdyx doesn&apos;t sell Customer Data or use it for advertising. It doesn&apos;t use Customer Data to train
          models unless Customer asks it to. Verdyx turns off model improvement for Customer&apos;s team when this
          agreement starts. If an owner or admin of the team turns it on again, that is Customer&apos;s instruction to use
          confirmed reports of wrong verdicts as the privacy policy describes.
        </p>
      </section>

      <section>
        <h2>3. Customer&apos;s responsibilities</h2>
        <p>
          Customer makes sure it has the right to send Customer Data to Verdyx, tells people about it where the law
          requires, and decides what to scan. Customer shouldn&apos;t choose files for scanning because they hold
          sensitive data, such as health records, and should keep its accounts and API keys safe.
        </p>
      </section>

      <section>
        <h2>4. Confidentiality</h2>
        <p>
          Verdyx keeps Customer Data confidential. Only people who need it to run or support the service may access it,
          and each of them must be bound to keep it confidential.
        </p>
      </section>

      <section>
        <h2>5. Security</h2>
        <p>
          Verdyx keeps in place the measures in Annex II, and others where needed, so that security fits the risk, as
          Article 32 of the GDPR requires. Verdyx may change the measures, but not in a way that lowers the overall level
          of protection.
        </p>
      </section>

      <section>
        <h2>6. Subprocessors</h2>
        <p>
          Customer gives Verdyx general permission to use subprocessors. The current ones are in Annex III and on the{" "}
          <a href="/subprocessors">subprocessor page</a>.
        </p>
        <ul>
          <li>
            Verdyx emails Customer at least {DPA_TERMS.noticeDays} days before a new subprocessor starts handling Customer
            Data, or replaces another.
          </li>
          <li>
            Customer may object within that time, for a reason to do with data protection. Both sides then look for a
            solution in good faith. If there isn&apos;t one before the change, Customer may end the affected service and
            gets back the fees it paid for the time after that.
          </li>
          <li>
            Verdyx binds each subprocessor by contract to the same data protection duties as this agreement, and stays
            fully liable to Customer for what a subprocessor does.
          </li>
        </ul>
        <p>
          The lookup services in Annex III answer a question about a file or website under their own terms, and Customer
          instructs Verdyx to ask them when it runs a scan. What they receive can include personal data, such as an email
          address inside a link. Verdyx gives the same notice before adding one, and Customer may object in the same way.
        </p>
      </section>

      <section>
        <h2>7. Helping Customer</h2>
        <ul>
          <li>
            <strong>People&apos;s rights requests.</strong> Customer can view and delete scans in the service. If
            that isn&apos;t enough to answer someone&apos;s request, Verdyx helps. If a person writes to Verdyx about
            Customer Data, Verdyx passes the request on without delay and doesn&apos;t answer it itself.
          </li>
          <li>
            <strong>Other duties.</strong> Taking into account what it does and knows, Verdyx helps Customer with
            security, breach notices, data protection impact assessments and consulting the authorities (Articles 32 to
            36 of the GDPR).
          </li>
        </ul>
      </section>

      <section>
        <h2>8. Personal data breaches</h2>
        <p>
          Verdyx tells Customer about a personal data breach affecting Customer Data without undue delay, and within{" "}
          {DPA_TERMS.breachHours} hours of becoming aware of it. The notice goes to the contact in the signature block and
          says what is known about:
        </p>
        <ul>
          <li>what happened, and which people and records are affected;</li>
          <li>the likely consequences;</li>
          <li>what has been done or is planned;</li>
          <li>who to contact.</li>
        </ul>
        <p>
          What isn&apos;t known yet follows as soon as it is. Verdyx takes reasonable steps to contain the breach. Giving
          notice isn&apos;t an admission of fault.
        </p>
      </section>

      <section>
        <h2>9. When the service ends</h2>
        <p>
          Until the service ends, Customer can download its team&apos;s data, and get its scans and reports through the
          API. After that Verdyx will, as
          Customer chooses, delete or return Customer Data within {DPA_TERMS.deletionDays} days, and confirm the deletion
          in writing. If Customer doesn&apos;t choose, Verdyx deletes it. Deleting a team in the service deletes
          its scans and their files at once, except scans with an open bounty posted by
          someone in the team.
          Encrypted backups expire on their own, which takes up to {RETENTION.backups} more days; until then this
          agreement still protects them. Verdyx keeps Customer Data longer only if a law that applies to it requires that.
        </p>
      </section>

      <section>
        <h2>10. Information and audits</h2>
        <p>
          Verdyx gives Customer the information needed to show that it meets Article 28 of the GDPR, and allows and helps
          with audits by Customer or an independent auditor Customer appoints.
        </p>
        <ul>
          <li>
            Verdyx first answers in writing, using the <a href="/security-questionnaire">security questionnaire</a> and
            any reports it has. If that isn&apos;t enough, Customer may audit the parts that are still unclear.
          </li>
          <li>
            Customer may audit {DPA_TERMS.auditsPerYear === 1 ? "once" : `${DPA_TERMS.auditsPerYear} times`} a year, with{" "}
            {DPA_TERMS.noticeDays} days&apos; notice, and also after a personal data breach or when an authority requires
            it.
          </li>
          <li>
            Audits happen in working hours, are kept confidential, and don&apos;t give access to other customers&apos;
            data. Each side pays its own costs.
          </li>
        </ul>
        <p>Nothing in this section limits the audit rights in the EU Clauses or those of an authority.</p>
      </section>

      <section>
        <h2>11. Transfers to other countries</h2>
        <p>
          Verdyx&apos;s servers are in India, and some subprocessors are in the United States. When Customer Data covered
          by the GDPR goes to a country that the European Commission hasn&apos;t found to protect it adequately, the EU
          Clauses are part of this agreement. Signing this agreement counts as signing them and their annexes. They
          apply like this:
        </p>
        <ul>
          <li>
            <strong>Modules:</strong> Module Two applies when Customer is a controller, and Module Three when Customer is
            a processor. Customer is the data exporter and Verdyx is the data importer.
          </li>
          <li>
            <strong>Clause 7</strong> (others joining later) applies.
          </li>
          <li>
            <strong>Clause 9(a):</strong> Option 2, general written authorisation, with {DPA_TERMS.noticeDays} days&apos;
            notice.
          </li>
          <li>
            <strong>Clause 11(a):</strong> the optional wording doesn&apos;t apply.
          </li>
          <li>
            <strong>Clause 17:</strong> Option 1, the law of Ireland. <strong>Clause 18(b):</strong> the courts of
            Ireland.
          </li>
          <li>
            <strong>Annexes:</strong> Annexes I, II and III below are the annexes to the EU Clauses.
          </li>
        </ul>
        <p>
          For Customer Data covered by the UK GDPR, the EU Clauses apply as changed by the International Data Transfer
          Addendum issued by the UK Information Commissioner, in the version in force when this agreement is signed. The
          annexes and choices here fill in its tables, and neither side may end it under its Section 19.
        </p>
      </section>

      <section>
        <h2>12. General</h2>
        <ul>
          <li>
            <strong>Order of priority:</strong> if the documents conflict, the EU Clauses come first, then this
            agreement, then the main agreement.
          </li>
          <li>
            <strong>Liability:</strong> between Customer and Verdyx, the limits in the main agreement apply to this
            agreement too, as far as the law allows. They don&apos;t limit anyone&apos;s rights under the EU Clauses or
            what a person can claim under data protection law.
          </li>
          <li>
            <strong>Start and length:</strong> this agreement applies once both sides have signed, and lasts as long as
            Verdyx holds Customer Data.
          </li>
          <li>
            <strong>Changes:</strong> only in writing, agreed by both sides. Publishing a new version of this page
            doesn&apos;t change an agreement that has already been signed.
          </li>
          <li>
            <strong>Governing law:</strong> the law and courts named in the main agreement or, if it names none, those
            written in the signature block. The EU Clauses follow section 11.
          </li>
        </ul>
      </section>

      <section>
        <h2>Annex I: the processing</h2>
        <table>
          <tbody>
            {(
              [
                ["Data exporter", "Customer, with the address and contact in the signature block. Controller, or processor for someone else."],
                ["Data importer", <>Verdyx, with the address in the signature block. Processor. Contact: <ContactLink />.</>],
                ["Subject matter and purpose", "Scanning files, web addresses, websites and reported emails for malware and phishing, and showing, storing and sending the results."],
                ["What is done", "Receiving, storing, analysing, looking up with outside services, showing, sending and deleting."],
                ["Categories of people", "People who report emails to Customer's phishing mailbox, and anyone whose personal data is in what Customer scans, such as the senders and recipients of an email."],
                ["Types of data", "Files and emails and whatever they contain; the email addresses of people who report emails; web addresses, including links in emails; and scan results."],
                ["Sensitive data", "None is asked for. A scanned file or email may contain some. The measures in Annex II apply to all files alike."],
                ["How often", "Continuously, whenever Customer uses the service."],
                [
                  "Duration and retention",
                  `For as long as Customer uses the service, then as section 9 says. Uploaded files are deleted ${RETENTION.uploadedFiles} days after they're scanned. Scans are kept until Customer deletes them or for the period it sets.`,
                ],
                ["Subprocessors", "As in Annex III, for the purposes given there and the same duration."],
                ["Supervisory authority", "The one named in the signature block, as Clause 13 of the EU Clauses requires."],
              ] as [string, React.ReactNode][]
            ).map(([k, v]) => (
              <tr key={k}>
                <th scope="row" className="w-1/3 border-t border-border !align-top">
                  {k}
                </th>
                <td>{v}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <h2>Annex II: security measures</h2>
        <ul>
          <li>
            <strong>Encryption in transit:</strong> connections to the website and API use HTTPS, with HSTS.
          </li>
          <li>
            <strong>Encryption at rest:</strong> Oracle Cloud and Cloudflare R2 encrypt their storage with AES-256.
            Database backups are also encrypted by Verdyx before they leave the server. Two-factor keys, identity provider
            secrets and SIEM credentials are encrypted in the database.
          </li>
          <li>
            <strong>Passwords and keys:</strong> passwords are stored only as Argon2 hashes and API keys only as SHA-256
            hashes.
          </li>
          <li>
            <strong>Access:</strong> scans are private to the account or team they belong to. Teams have roles, single
            sign-on and automatic provisioning (SCIM), and people can turn on two-factor sign-in, which a team can
            require. Repeated failed sign-ins are blocked for a
            while.
          </li>
          <li>
            <strong>Network:</strong> only the web server and SSH, for administration, are open to the internet. The
            database and analysis services are on private networks.
          </li>
          <li>
            <strong>Handling dangerous files:</strong> Verdyx reads files to analyse them and doesn&apos;t run them on
            its servers.
          </li>
          <li>
            <strong>Logging:</strong> sign-ins, scans and changes to accounts, keys and teams are recorded for{" "}
            {RETENTION.activityLogMonths} months.
          </li>
          <li>
            <strong>Backups:</strong> the database is backed up every night, and a restore of the newest backup is tested
            every night. Uploaded files aren&apos;t backed up.
          </li>
          <li>
            <strong>Development:</strong> changes go through a pull request with automated tests, and are scanned for
            known vulnerabilities and leaked secrets.
          </li>
          <li>
            <strong>Data minimisation and deletion:</strong> uploaded files are deleted after{" "}
            {RETENTION.uploadedFiles} days, and Customer can set how long scans are kept.
          </li>
          <li>
            <strong>Subprocessors:</strong> chosen for their own security, and given only the data their job needs.
          </li>
        </ul>
      </section>

      <section>
        <h2>Annex III: subprocessors</h2>
        <p>
          On the date at the top of this page. Stripe is left out because it handles only billing details, for which
          Verdyx is the controller.
        </p>
        <ul>
          {servicesIn("processor")
            .filter((s) => s.name !== "Stripe")
            .map((s) => (
              <li key={s.name}>
                <strong>{s.name}</strong> ({s.based}): {s.what}
              </li>
            ))}
        </ul>
        <p>Lookup services, which receive only what is stated and act under their own terms (section 6):</p>
        <ul>
          {servicesIn("lookup").map((s) => (
            <li key={s.name}>
              <strong>{s.name}</strong> {s.what}
            </li>
          ))}
        </ul>
      </section>

      <section className="break-inside-avoid">
        <h2>Signatures</h2>
        <p>By signing, each side agrees to this agreement, its annexes and, where section 11 applies, the EU Clauses.</p>
        <div className="mt-6 grid gap-10 sm:grid-cols-2 print:grid-cols-2">
          <SignatureColumn
            party="Customer"
            fields={[
              "Full legal name of the organisation",
              "Address and country",
              "Role: controller, or processor for someone else",
              "Contact, also for breach notices (name, position, email)",
              "Data protection authority (for EU or UK data)",
              "Signed by (name and position)",
              "Signature",
              "Date",
            ]}
          />
          <SignatureColumn
            party="Verdyx"
            fields={[
              "Full legal name of the person who runs Verdyx",
              "Address and country",
              "Contact (name, position, email)",
              "Governing law and courts, if the main agreement names none",
              "Signature",
              "Date",
            ]}
          />
        </div>
      </section>
    </>
  );
}
