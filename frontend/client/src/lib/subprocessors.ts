/**
 * Every outside company or service that Verdyx sends data to. The one list
 * behind /subprocessors, the privacy policy's "Who processes the data", and
 * Annex III of the data processing agreement.
 *
 * Adding a service here changes a published promise: the data processing
 * agreement gives customers notice of new `processor` entries before they
 * start (DPA_TERMS.noticeDays). tests/legal-pack.test.tsx fails when the
 * lookup code contacts a host that isn't listed.
 */

/** Date the list last changed. */
export const SUBPROCESSORS_UPDATED = "28 December 2026";

/**
 * - `processor`: works for Verdyx and may hold customers' data.
 * - `lookup`: answers a question about a file or website, and gets only what's needed to ask it.
 * - `browser`: contacted by the visitor's own browser, not by Verdyx's servers.
 * - `choice`: used only when someone turns it on or chooses it.
 */
export type ServiceGroup = "processor" | "lookup" | "browser" | "choice";

export interface Service {
  name: string;
  group: ServiceGroup;
  /** What it does and what it receives. Shown word for word on both pages. */
  what: string;
  /** Where the company is based, and where the data is if that's fixed. */
  based?: string;
  /** Hosts our code contacts, checked against the source by a test. */
  hosts?: string[];
}

export const SERVICES: Service[] = [
  {
    name: "Oracle Cloud",
    group: "processor",
    what: "runs the servers in India that analyse files. The database and uploaded files are stored there.",
    based: "United States; servers in India",
  },
  {
    name: "Cloudflare",
    group: "processor",
    what: "serves the website and passes its requests to our servers, receives emails sent to phishing mailboxes and to our contact addresses, and stores the encrypted database backups (R2).",
    based: "United States; worldwide network",
  },
  {
    name: "GitHub",
    group: "processor",
    what: "hosts our code and runs our automated checks. One of them restores the newest database backup on a temporary GitHub machine each night to prove it works; the copy is deleted when the check ends.",
    based: "United States",
  },
  {
    name: "Brevo",
    group: "processor",
    what: "sends our emails, such as password resets, alerts and answers to reported emails. It receives the address and the message.",
    based: "France",
  },
  {
    name: "Stripe",
    group: "processor",
    what: "handles payments for paid plans: it receives the card and billing details you enter on its page, and the team's name and your email address from us. We never see or store card numbers.",
    based: "United States and Ireland",
  },
  {
    name: "Sentry",
    group: "processor",
    what: "receives error reports when something breaks. From our servers: the error and the log lines before it, with email addresses, IP addresses and links removed; they can still name a file, a domain or an account number. From your browser: the error, the page address without its query string, and your browser and system type. Not cookies, form input or files.",
    based: "United States",
  },
  {
    name: "abuse.ch",
    group: "lookup",
    what: "(URLhaus, ThreatFox, MalwareBazaar) gets a file's hash, or the web address you scanned, to check it against its lists of known threats. The file itself is not sent, and no account details are.",
    hosts: ["mb-api.abuse.ch", "urlhaus-api.abuse.ch", "threatfox-api.abuse.ch", "threatfox.abuse.ch"],
  },
  {
    name: "VirusTotal",
    group: "lookup",
    what: "gets a file's hash, or the web address you scanned, so we can read the result of its last analysis and, for Behavioral Analysis, the behaviour its sandboxes recorded. Other scans only look results up. A Behavioral Analysis of a file VirusTotal hasn't seen uploads the file so its sandboxes can run it, but only if you, or the team the scan is saved to, turned that on in the privacy settings. It's off by default. An uploaded file and its name are kept by VirusTotal, and its customers can download it.",
    hosts: ["www.virustotal.com"],
  },
  {
    name: "Hybrid Analysis",
    group: "lookup",
    what: "gets a file's hash, when this lookup is switched on, to read what it already knows about the file.",
    hosts: ["www.hybrid-analysis.com"],
  },
  {
    name: "Google Safe Browsing",
    group: "lookup",
    what: "gets the web address you scanned, to check it against Google's phishing and malware lists.",
    hosts: ["safebrowsing.googleapis.com"],
  },
  {
    name: "RDAP",
    group: "lookup",
    what: "(rdap.org and the domain's registry) gets the domain name of the address you scanned, to read when it was registered.",
    hosts: ["rdap.org"],
  },
  {
    name: "Cloudflare DNS",
    group: "lookup",
    what: "gets the domain names a website check looks up, and your organisation's domain when you verify it for single sign-on.",
    hosts: ["cloudflare-dns.com"],
  },
  {
    name: "ipwho.is and Shodan InternetDB",
    group: "lookup",
    what: "get the IP address of the website you check, to say where it's hosted and which ports are known to be open. Never your own IP address.",
    hosts: ["ipwho.is", "internetdb.shodan.io"],
  },
  {
    name: "Cert Spotter and crt.sh",
    group: "lookup",
    what: "get the domain name of the website you check, to list its certificates and subdomains.",
    hosts: ["api.certspotter.com", "crt.sh"],
  },
  {
    name: "Internet Archive",
    group: "lookup",
    what: "(Wayback Machine) gets the address of the website you check, to find archived copies and old pages.",
    hosts: ["archive.org", "web.archive.org"],
  },
  {
    name: "AlienVault OTX",
    group: "lookup",
    what: "gets the host name of the website you check, to find addresses already reported for it.",
    hosts: ["otx.alienvault.com"],
  },
  {
    name: "Have I Been Pwned",
    group: "lookup",
    what: "gets the domain name of the website you check, to list publicly known breaches of that site. No email addresses are sent.",
    hosts: ["haveibeenpwned.com"],
  },
  {
    name: "OSV, NVD and FIRST",
    group: "lookup",
    what: "get the names and versions of software found on a website, or the numbers of known vulnerabilities, to look up their details. They don't get the website's name.",
    hosts: ["api.osv.dev", "services.nvd.nist.gov", "api.first.org"],
  },
  {
    name: "Google Fonts and jsDelivr",
    group: "browser",
    what: "deliver this website's fonts. Your browser contacts them directly, so they see your IP address and browser type.",
    hosts: ["fonts.googleapis.com", "fonts.gstatic.com", "cdn.jsdelivr.net"],
  },
  {
    name: "WordPress.com",
    group: "browser",
    what: "(mShots) makes the thumbnail in a website check. Your browser asks for it when you view that part of the report, so it sees the checked address, your IP address and your browser type.",
    hosts: ["s0.wp.com"],
  },
  {
    name: "Google and GitHub sign-in",
    group: "choice",
    what: "are used only if you choose to sign in with them.",
  },
  {
    name: "Services you connect",
    group: "choice",
    what: "(such as Slack, Microsoft Teams, Splunk, Microsoft Sentinel, GitHub Issues, your identity provider, storage buckets or webhooks) receive what you set them up to receive.",
  },
  {
    name: "Base Sepolia",
    group: "choice",
    what: "is the public test blockchain behind bounties and wallets. If you connect a wallet, your browser contacts its server (sepolia.base.org), which sees your IP address. Your wallet address and transactions are public there and can't be deleted.",
    hosts: ["sepolia.base.org"],
  },
];

export const servicesIn = (group: ServiceGroup) => SERVICES.filter((s) => s.group === group);
