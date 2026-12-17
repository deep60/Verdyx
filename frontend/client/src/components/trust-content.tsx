/**
 * The trust page (verdyx.dev/trust): what happens to what you send Verdyx,
 * who runs it, and how it's secured, in one place for buyers and security
 * reviewers. It summarises the privacy policy (legal-content.tsx) and the
 * SLA (sla-content.tsx) rather than adding new promises; tests/trust.test.tsx
 * keeps the retention figures equal to the privacy policy's.
 */
import { LEGAL_CONTACT_EMAIL } from "@/components/legal-content";
import { SLA_UPTIME } from "@/components/sla-content";

/** Date the current text took effect. Bump it whenever the wording changes. */
export const TRUST_UPDATED = "9 December 2026";

const REPO = "https://github.com/deep60/Verdyx";

/** Retention, in days. The privacy policy states the same numbers. */
export const RETENTION = {
  uploadedFiles: 30,
  signedOutScans: 90,
  choices: [30, 90, 180, 365],
  backups: 30,
  activityLogMonths: 12,
};

export const TRUST_META = {
  title: "Trust and security",
  description:
    "Where Verdyx stores your files and scans, how long it keeps them, who else sees them, how the service is secured, and what isn't in place yet. Files are deleted after 30 days and never used for training.",
};

/** The short answers a security questionnaire asks first. */
export const AT_A_GLANCE: [string, string][] = [
  ["Where data is stored", "Oracle Cloud (India) for the servers and database; Cloudflare R2 for uploaded files and encrypted backups."],
  ["Uploaded files", `Deleted ${RETENTION.uploadedFiles} days after they're scanned. The scan and its results stay.`],
  [
    "Your scans",
    `Kept until you delete them, or for the period you choose: ${RETENTION.choices.join(", ")} days.`,
  ],
  ["Scans made while signed out", `Deleted after ${RETENTION.signedOutScans} days.`],
  ["Backups", `Encrypted, kept ${RETENTION.backups} days.`],
  ["Training", "Files and pages are never used to train models. A confirmed report of a wrong verdict can train Verdyx's own detection models from the file's features or the link, unless you turn that off."],
  ["Tracking", "No advertising or tracking cookies, and no analytics."],
  ["Files sent to third parties", "None by default. Hash and address lookups only, unless you turn file upload on."],
  ["Source code", "Public on GitHub."],
];

function ContactLink() {
  return <a href={`mailto:${LEGAL_CONTACT_EMAIL}`}>{LEGAL_CONTACT_EMAIL}</a>;
}

export function TrustIntro() {
  return (
    <p>
      You&apos;re sending Verdyx suspicious files, sometimes from inside your company. This page says where they go, how
      long they stay, who else sees them, and how the service is protected, including what isn&apos;t in place yet. The
      binding details are in the <a href="/privacy">privacy policy</a> and the <a href="/terms">terms</a>.
    </p>
  );
}

export function TrustContent() {
  return (
    <>
      <section>
        <h2>At a glance</h2>
        <table>
          <tbody>
            {AT_A_GLANCE.map(([q, a]) => (
              <tr key={q}>
                <th scope="row" className="w-2/5 border-t border-border !align-top">
                  {q}
                </th>
                <td>{a}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section>
        <h2>Who runs Verdyx</h2>
        <p>
          Verdyx is in beta and run by a small, independent team. The whole service, from the scanning engines to this
          website, is <a href={REPO}>open source</a>, so you can read exactly what happens to a file before you send one.
          Questions about anything on this page: <ContactLink />.
        </p>
      </section>

      <section>
        <h2>Where your data is</h2>
        <ul>
          <li>The servers that analyse files, and the database, run on Oracle Cloud in India.</li>
          <li>Uploaded files are stored on Cloudflare R2 until they&apos;re deleted.</li>
          <li>Database backups are encrypted before they leave the server, and stored on Cloudflare R2.</li>
          <li>Cloudflare serves the website.</li>
        </ul>
      </section>

      <section>
        <h2>How long we keep it</h2>
        <ul>
          <li>
            Uploaded files: deleted {RETENTION.uploadedFiles} days after they&apos;re scanned. The verdict, the engines&apos;
            results and the hashes stay with the scan.
          </li>
          <li>
            Your scans: kept until you delete them, or automatically after the period you choose under Profile → Data (
            {RETENTION.choices.join(", ")} days). A team&apos;s owners set the same for the team&apos;s scans.
          </li>
          <li>Scans made while signed out: deleted after {RETENTION.signedOutScans} days.</li>
          <li>Activity log: kept for {RETENTION.activityLogMonths} months.</li>
          <li>Encrypted backups: kept for {RETENTION.backups} days, so anything you delete is gone from them within {RETENTION.backups} days.</li>
        </ul>
        <p>
          You can delete a scan from its report page, download all your data under Profile → Data, and delete your
          account from your profile.
        </p>
      </section>

      <section>
        <h2>What we don&apos;t do with it</h2>
        <ul>
          <li>
            We don&apos;t train AI or machine-learning models on your files or pages. The only exception you control: a
            confirmed report of a wrong verdict can teach Verdyx&apos;s own detection models from the file&apos;s features
            or the link, unless you turn that off under Profile → Privacy.
          </li>
          <li>We don&apos;t sell data, show ads, or build advertising profiles.</li>
          <li>We don&apos;t use tracking cookies or analytics.</li>
        </ul>
      </section>

      <section>
        <h2>Who else sees it</h2>
        <p>
          To check a file or address against known threats, Verdyx looks it up with outside services. By default only a
          file&apos;s hash or the web address is sent, never the file:
        </p>
        <ul>
          <li>abuse.ch (URLhaus, ThreatFox, MalwareBazaar), VirusTotal and Google Safe Browsing receive hashes or addresses.</li>
          <li>
            VirusTotal receives the file itself only if you, or the team the scan belongs to, turn on uploads for
            Behavioral Analysis in the privacy settings. It&apos;s off by default. VirusTotal keeps files it receives,
            and its customers can download them.
          </li>
          <li>Brevo sends account emails, Stripe handles payments, and Sentry receives error reports without IP addresses, cookies or files.</li>
        </ul>
        <p>
          The full list, with what each one receives, is under &ldquo;Who processes the data&rdquo; in the{" "}
          <a href="/privacy">privacy policy</a>.
        </p>
      </section>

      <section>
        <h2>Who can see your scans</h2>
        <ul>
          <li>Scans you make while signed in are private to your account.</li>
          <li>Scans saved to a team are visible to that team&apos;s members, and no one else.</li>
          <li>
            Scans made while signed out have no owner: anyone with the link can open the result. Sign in before scanning
            anything confidential.
          </li>
        </ul>
      </section>

      <section>
        <h2>Controls for teams</h2>
        <ul>
          <li>
            <strong>Single sign-on</strong> through your own OpenID Connect provider. Your email domain has to be proven
            with a DNS record first, and you can require SSO for everyone in it.
          </li>
          <li>
            <strong>SCIM provisioning</strong>, so people are added and removed from your directory.
          </li>
          <li>
            <strong>Activity log</strong>: sign-ins, key and team changes and scans. Owners and admins see the
            team&apos;s; everyone can see and export their own.
          </li>
          <li>
            <strong>Roles</strong>, retention settings, and the choice of whether files may ever leave Verdyx for
            outside sandboxes.
          </li>
        </ul>
      </section>

      <section>
        <h2>How the service is protected</h2>
        <ul>
          <li>Every connection uses HTTPS, with HSTS.</li>
          <li>Passwords are stored only as Argon2 hashes, and API keys only as SHA-256 hashes.</li>
          <li>
            Password accounts can turn on two-factor sign-in with an authenticator app, with one-time recovery codes.
            The app&apos;s key is stored encrypted, and recovery codes only as hashes.
          </li>
          <li>The analysis servers aren&apos;t reachable from the internet, only through Verdyx&apos;s API.</li>
          <li>Identity provider secrets and SIEM credentials are stored encrypted.</li>
          <li>
            Scanned web pages are fetched by our servers, so the site you check sees us, not you, and its scripts never
            run in your browser.
          </li>
        </ul>
      </section>

      <section>
        <h2>How it&apos;s built</h2>
        <ul>
          <li>Every change is scanned by CodeQL and Trivy before it ships, and dependencies are kept patched with Dependabot.</li>
          <li>Release artifacts are signed with Sigstore Cosign and come with SLSA provenance, and every build produces a software bill of materials.</li>
          <li>
            Detection is measured in the open: the <a href="/benchmark">benchmark</a> publishes its samples, method and
            results.
          </li>
        </ul>
      </section>

      <section>
        <h2>Availability</h2>
        <p>
          The <a href="/status">status page</a> shows live state and 90 days of measured uptime. Enterprise teams get a{" "}
          {SLA_UPTIME}% monthly uptime commitment with service credits; see the <a href="/sla">SLA</a>.
        </p>
      </section>

      <section>
        <h2>Not in place yet</h2>
        <ul>
          <li>
            No SOC 2 or ISO 27001 report. If your review needs one, write to <ContactLink /> and we&apos;ll answer your
            questionnaire directly.
          </li>
        </ul>
      </section>

      <section>
        <h2>Reporting a security problem</h2>
        <p>
          Please report it privately through a <a href={`${REPO}/security/advisories/new`}>GitHub security advisory</a>,
          not a public issue. Our contact details are also in{" "}
          <a href="/.well-known/security.txt">security.txt</a>.
        </p>
      </section>
    </>
  );
}
