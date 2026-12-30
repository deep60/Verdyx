/**
 * Answers to the questions security reviewers ask, on
 * verdyx.dev/security-questionnaire. Grouped by the 17 domains of the Cloud
 * Controls Matrix, which CAIQ uses, but asked in our own words: the official
 * question text belongs to the Cloud Security Alliance.
 *
 * Every answer must be true today. Say "No" or "Partly" rather than round up.
 */

export type Answer = "Yes" | "Partly" | "No" | "Not applicable";

export interface QA {
  domain: string;
  q: string;
  answer: Answer;
  detail: string;
}

export const CAIQ_DOMAINS: { id: string; name: string }[] = [
  { id: "A&A", name: "Audit and assurance" },
  { id: "AIS", name: "Application and interface security" },
  { id: "BCR", name: "Business continuity and resilience" },
  { id: "CCC", name: "Change control and configuration" },
  { id: "CEK", name: "Cryptography, encryption and keys" },
  { id: "DCS", name: "Data centre security" },
  { id: "DSP", name: "Data security and privacy" },
  { id: "GRC", name: "Governance, risk and compliance" },
  { id: "HRS", name: "Human resources" },
  { id: "IAM", name: "Identity and access management" },
  { id: "IPY", name: "Interoperability and portability" },
  { id: "IVS", name: "Infrastructure security" },
  { id: "LOG", name: "Logging and monitoring" },
  { id: "SEF", name: "Security incidents" },
  { id: "STA", name: "Supply chain" },
  { id: "TVM", name: "Threats and vulnerabilities" },
  { id: "UEM", name: "Staff devices" },
];

const qa = (domain: string, q: string, answer: Answer, detail: string): QA => ({ domain, q, answer, detail });

export const ANSWERS: QA[] = [
  qa("A&A", "Do you have a SOC 2 or ISO 27001 report?", "No", "No independent audit has been done yet."),
  qa("A&A", "Can customers audit you?", "Yes", "Once a year and after a breach, under the data processing agreement. Written answers come first."),
  qa("A&A", "Can customers inspect how the service works?", "Yes", "All of the source code is public on GitHub, with its automated checks and their results."),

  qa("AIS", "Is code tested before release?", "Yes", "Automated tests run on every pull request that changes the services or website."),
  qa("AIS", "Is code scanned for security problems?", "Yes", "Trivy checks the repository on every pull request and every day. CodeQL analyses the website's code. Dependencies are checked against vulnerability advisories."),
  qa("AIS", "Is input checked, and is use of the API limited?", "Yes", "Requests are validated and size-limited. Sign-in, scans and website checks are rate-limited per account, or per IP address when signed out."),
  qa("AIS", "Is the API documented and authenticated?", "Yes", "It has an OpenAPI description. API keys have scopes, can be revoked, and are stored only as hashes."),

  qa("BCR", "Is data backed up?", "Partly", "The database is backed up every night, encrypted, and kept for 30 days in another provider's storage. Uploaded files aren't backed up; they're deleted after 30 days anyway."),
  qa("BCR", "Are backups tested?", "Yes", "Every night the newest backup is restored in full on a separate machine. A failure sends an email."),
  qa("BCR", "Can the service move to a second site if the first one fails?", "No", "Verdyx runs in one Oracle Cloud location. It would be rebuilt from backups, and up to a day of data could be lost. No recovery time has been measured."),
  qa("BCR", "Is there an uptime commitment?", "Yes", "Enterprise plans have a 99.9% monthly SLA with service credits. Uptime for the last 90 days is public on the status page."),

  qa("CCC", "Do changes follow a set process?", "Yes", "Changes reach the main branch only through a pull request. Force-pushes to it and deleting it are blocked."),
  qa("CCC", "Must a second person approve each change?", "No", "The team is small, and the same person may write and merge a change. Nothing technical stops a merge before the checks pass."),
  qa("CCC", "Can a bad release be undone?", "Partly", "Each backend build is kept as a versioned image, so an earlier one can be put back by hand. Database changes aren't reversed automatically."),

  qa("CEK", "Is data encrypted in transit?", "Yes", "The website and API use HTTPS, with HSTS. Traffic between our own servers and services stays on private networks and isn't encrypted there."),
  qa("CEK", "Is data encrypted at rest?", "Yes", "Oracle Cloud and Cloudflare R2 encrypt their storage with AES-256. We also encrypt backups before they leave the server, and the most sensitive settings inside the database."),
  qa("CEK", "Can customers use their own encryption keys?", "No", "Keys are managed by the storage providers and by Verdyx."),
  qa("CEK", "Are keys kept in a dedicated vault, with a rotation schedule?", "No", "They're kept in a settings file on the server, never in the source code. They're rotated when there's a reason to, not on a schedule."),

  qa("DCS", "Do you run your own data centres?", "Not applicable", "Verdyx runs on Oracle Cloud, which is responsible for the buildings, hardware and physical access."),
  qa("DCS", "Can customers choose where their data is stored?", "No", "The servers, database and uploaded files are in India. Encrypted backups are on Cloudflare R2."),

  qa("DSP", "Do you offer a data processing agreement?", "Yes", "It covers GDPR Article 28 and includes the EU standard contractual clauses."),
  qa("DSP", "Do you publish who else handles the data?", "Yes", "The subprocessor page lists every outside service and what it receives."),
  qa("DSP", "Can customers delete their data and set how long it's kept?", "Yes", "Signed-in users can delete a scan at any time, unless a bounty still needs it, and teams can keep scans for 30, 90, 180 or 365 days. Backups normally expire within 30 days. Deleting a team deletes its scans and files too, except scans with an open bounty posted by someone in the team."),
  qa("DSP", "Is customer data used to train models?", "Partly", "Files and pages never are. A confirmed report of a wrong verdict can train our own models from the file's features or the link, unless the team turns that off. We turn it off for customers who sign the data processing agreement."),
  qa("DSP", "Are files sent to anyone else for analysis?", "No", "Not by default: outside services get only a hash or address, including links found in emails. A team can choose to let Behavioral Analysis upload files to VirusTotal."),
  qa("DSP", "Is customer data kept out of testing?", "Partly", "Automated tests use made-up data. The nightly backup check restores a real copy on a temporary GitHub machine, which is deleted afterwards."),

  qa("GRC", "Is there a formal security management programme?", "No", "There's a published threat model, incident plans and operating guides, but no formal programme with scheduled reviews."),
  qa("GRC", "Is someone responsible for security?", "Yes", "The person who runs Verdyx is."),

  qa("HRS", "Do staff go through background checks?", "No", "Verdyx is run by a small team, and there's no formal screening."),
  qa("HRS", "Is there regular security training?", "No", "There's no formal training programme."),
  qa("HRS", "Are people with access bound to confidentiality?", "Partly", "The data processing agreement requires it of everyone who can access customer data. There are no separate signed undertakings."),

  qa("IAM", "Do you support single sign-on?", "Yes", "With any OpenID Connect provider, such as Okta or Microsoft Entra ID. A team can require it for its domain. SAML isn't supported."),
  qa("IAM", "Do you support automatic provisioning?", "Yes", "SCIM adds and removes people from the team."),
  qa("IAM", "Do you support two-factor sign-in?", "Yes", "Anyone with a password can turn it on, with an authenticator app. A team can require it: members without it can't open the team. Signing in with the team's own identity provider counts, and that provider handles its second factor."),
  qa("IAM", "Is access based on roles?", "Yes", "Teams have owners, admins, members and viewers."),
  qa("IAM", "Can Verdyx's administrators see customers' scans?", "Yes", "They can open any scan, for support and to handle abuse."),
  qa("IAM", "Are passwords protected?", "Yes", "They're at least 8 characters and stored only as Argon2 hashes. Ten failed attempts block sign-in for a while."),

  qa("IPY", "Can customers get their data out?", "Yes", "Team owners and admins can download the team's scans, results, members, settings, issues and activity as one JSON file, and each person can download their own. Uploaded files aren't included. Scans and reports are also available through the API."),
  qa("IPY", "Does it connect to other security tools?", "Yes", "Through the API, signed webhooks, Splunk, Microsoft Sentinel, Slack, Microsoft Teams and GitHub Issues."),

  qa("IVS", "Is the internal network separated from the internet?", "Yes", "Only the web server and SSH, for administration, accept public connections. The database and analysis services have no public port."),
  qa("IVS", "Are customers kept apart?", "Partly", "Every request is checked against the account or team that owns the data. Customers share the same servers and database."),
  qa("IVS", "Are the services restricted if one is broken into?", "Partly", "Each of our own services runs in its own container under an ordinary user, but most share one server. The tool that installs updates has administrator-level access to it."),
  qa("IVS", "Is malware run on your servers?", "No", "Files are read and analysed, not run."),

  qa("LOG", "Is there an audit log for customers?", "Yes", "A team's log records single sign-on sign-ins, scans and changes to keys and the team. Password sign-ins are in each person's own log. Both are kept for 12 months."),
  qa("LOG", "Can logs go to our SIEM?", "Yes", "Team events can be sent to Splunk or Microsoft Sentinel as they happen."),
  qa("LOG", "Is the service monitored?", "Yes", "Its health is checked every minute and shown on the status page, and errors are reported automatically."),

  qa("SEF", "Is there an incident response plan?", "Yes", "It's published with the source code, with severity levels, steps and how to notify customers. It hasn't been rehearsed in a formal exercise."),
  qa("SEF", "Do you tell customers about data breaches?", "Yes", "Within 48 hours of becoming aware of it, for customers with a signed data processing agreement."),
  qa("SEF", "Is someone available around the clock?", "Partly", "The SLA promises a first reply to critical Enterprise problems within 1 hour at any time. There's no staffed security operations centre."),

  qa("STA", "Do you know which components are in your software?", "Yes", "A software bill of materials is produced for the backend and website, and the container images we deploy are signed."),
  qa("STA", "Do you warn customers before adding a subprocessor?", "Yes", "At least 30 days before, under the data processing agreement, with a right to object."),
  qa("STA", "Do you formally assess your suppliers each year?", "No", "We use large, established providers, but there's no yearly review."),

  qa("TVM", "Has an outside firm done a penetration test?", "No", "None has been done yet."),
  qa("TVM", "Do you scan for known vulnerabilities?", "Yes", "Every day, and on every pull request. Dependency updates are proposed every week."),
  qa("TVM", "Do you promise fix times for vulnerabilities?", "No", "Serious problems are handled first, but there are no fixed deadlines."),
  qa("TVM", "Can researchers report problems privately?", "Yes", "Through a GitHub security advisory; security.txt has the link. There's no paid bug bounty for Verdyx itself."),

  qa("UEM", "Are staff devices centrally managed?", "No", "There's no device management system."),
  qa("UEM", "Is customer data kept off staff devices?", "Partly", "Files stay on the servers. Training examples (file features and links from confirmed reports) are downloaded to an administrator's computer to train models. Nothing technical stops an administrator from downloading more."),
];
