/** The subprocessor list (verdyx.dev/subprocessors). The data is in lib/subprocessors.ts. */
import { DPA_TERMS } from "@/components/dpa-content";
import { LEGAL_CONTACT_EMAIL } from "@/components/legal-content";
import { servicesIn, type ServiceGroup } from "@/lib/subprocessors";

export const SUBPROCESSORS_META = {
  title: "Subprocessors and outside services",
  description:
    "Every company and service Verdyx sends data to: who stores it, which lookup services get a hash or address, what each one receives, and how customers hear about changes.",
};

function ServiceTable({ group }: { group: ServiceGroup }) {
  const services = servicesIn(group);
  const based = services.some((s) => s.based);
  return (
    <div className="overflow-x-auto">
      <table>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">What it does and receives</th>
            {based && <th scope="col">Based in</th>}
          </tr>
        </thead>
        <tbody>
          {services.map((s) => (
            <tr key={s.name}>
              <th scope="row" className="border-t border-border !align-top">
                {s.name}
              </th>
              <td className="first-letter:uppercase">{s.what}</td>
              {based && <td>{s.based}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function SubprocessorsIntro() {
  return (
    <p>
      This page lists every outside company and service that Verdyx sends data to, and what each one gets. The{" "}
      <a href="/privacy">privacy policy</a> uses the same list.
    </p>
  );
}

export function SubprocessorsContent() {
  return (
    <>
      <section>
        <h2>Companies that work for us</h2>
        <p>
          These run parts of Verdyx and may hold customers&apos; data. They are the subprocessors in our{" "}
          <a href="/dpa">data processing agreement</a>. Stripe handles only billing details.
        </p>
        <ServiceTable group="processor" />
      </section>

      <section>
        <h2>Lookup services</h2>
        <p>
          A scan asks these what they know about a file or website. They get only what the question needs, never your
          account details or IP address. A web address is sent whole, so don&apos;t scan one that contains a password or
          private link.
        </p>
        <p>
          <strong>Links in emails count too.</strong> When you scan an email, or someone reports one to a phishing
          mailbox, up to five of its links are looked up in the same way. Our server never opens them, and leaves out
          anything after <code>?</code> or <code>#</code>. If we find an email address in the rest, only the site
          is looked up. A link can still hold a private code in its path.
        </p>
        <ServiceTable group="lookup" />
      </section>

      <section>
        <h2>Services your browser contacts</h2>
        <ServiceTable group="browser" />
      </section>

      <section>
        <h2>Only if you choose them</h2>
        <ServiceTable group="choice" />
      </section>

      <section>
        <h2>Changes to this list</h2>
        <p>
          Customers with a signed data processing agreement are emailed at least {DPA_TERMS.noticeDays} days before a new
          company or lookup service starts receiving their data, and can object. Anyone else can ask to be told by writing to{" "}
          <a href={`mailto:${LEGAL_CONTACT_EMAIL}`}>{LEGAL_CONTACT_EMAIL}</a>.
        </p>
      </section>
    </>
  );
}
