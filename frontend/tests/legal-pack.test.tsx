import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { DpaContent, DPA_TERMS } from "@/components/dpa-content";
import { PrivacyContent } from "@/components/legal-content";
import { QuestionnaireContent } from "@/components/questionnaire-content";
import { SubprocessorsContent } from "@/components/subprocessors-content";
import { RETENTION, TrustContent } from "@/components/trust-content";
import { ANSWERS, CAIQ_DOMAINS } from "@/lib/questionnaire";
import { SERVICES } from "@/lib/subprocessors";
import { renderLegalPages } from "@/legal-prerender";

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&#x27;|&apos;|&rsquo;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");
const html = {
  privacy: renderToStaticMarkup(<PrivacyContent />),
  trust: renderToStaticMarkup(<TrustContent />),
  subprocessors: renderToStaticMarkup(<SubprocessorsContent />),
  dpa: renderToStaticMarkup(<DpaContent />),
  questionnaire: renderToStaticMarkup(<QuestionnaireContent />),
};
const page = Object.fromEntries(Object.entries(html).map(([k, v]) => [k, text(v)])) as typeof html;
const repo = (p: string) => readFileSync(path.resolve(__dirname, "../..", p), "utf8");

/** Hosts a Rust source file calls, leaving out its comments and tests. */
function hostsCalled(file: string): string[] {
  const code = repo(file)
    .split("#[cfg(test)]")[0]
    .split("\n")
    .filter((l) => !l.trim().startsWith("//"))
    .join("\n");
  return [...code.matchAll(/https:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)/g)].map((m) => m[1]);
}

/** The code that looks things up with outside services. */
const LOOKUP_CODE = [
  "backend/api-gateway/src/handlers/web_intel.rs",
  "backend/api-gateway/src/handlers/web_recon.rs",
  "backend/api-gateway/src/handlers/cve.rs",
  "backend/analysis-engine/src/analyzers/hash_analyzer.rs",
  "backend/analysis-engine/src/scanners/abuse_ch.rs",
  "backend/analysis-engine/src/scanners/url_reputation.rs",
  "backend/analysis-engine/src/scanners/vt_sandbox.rs",
];

/** Public lists we download whole: nothing about a scan is sent. */
const DOWNLOADS = ["www.cisa.gov"];

describe("subprocessor list", () => {
  it("names every service the lookup code contacts", () => {
    const listed = new Set(SERVICES.flatMap((s) => s.hosts ?? []));
    for (const file of LOOKUP_CODE) {
      const hosts = hostsCalled(file).filter((h) => h !== "verdyx.dev" && !DOWNLOADS.includes(h));
      expect(hosts.length, `no hosts found in ${file}`).toBeGreaterThan(0);
      for (const h of hosts) expect(listed.has(h), `${h} (${file}) isn't in lib/subprocessors.ts`).toBe(true);
    }
  });

  it("names every outside host the website loads fonts from", () => {
    const listed = new Set(SERVICES.flatMap((s) => s.hosts ?? []));
    const src = repo("frontend/client/index.html") + repo("frontend/client/src/index.css");
    const fonts = [...src.matchAll(/https:\/\/(fonts\.[a-z.]+|cdn\.[a-z.]+)/g)].map((m) => m[1]);
    expect(fonts.length).toBeGreaterThan(0);
    for (const h of fonts) expect(listed.has(h), `${h} isn't in lib/subprocessors.ts`).toBe(true);
  });

  it("appears in full on the list and in the privacy policy, in the same words", () => {
    for (const s of SERVICES) {
      for (const p of [page.privacy, page.subprocessors]) {
        expect(p).toContain(s.name);
        expect(p).toContain(s.what);
      }
    }
  });
});

/**
 * Hosts in service code that need no entry: our own, examples and places the
 * customer picks, links shown to people, and documentation.
 */
const NOT_RECIPIENTS =
  /(^|\.)(verdyx\.(dev|com|invalid)|example\.(com|org)|acme\.(com|okta\.com)|github\.com|w3\.org|hooks\.slack\.com|basescan\.org|sepoliafaucet\.com|your-company\.okta\.com)$/;
/** Set by the customer's own destination, or named elsewhere in the list under the company's name. */
const COVERED_BY_NAME: Record<string, string> = {
  "api.github.com": "Services you connect",
  "login.microsoftonline.com": "Services you connect",
  "monitor.azure.us": "Services you connect",
  "monitor.azure.com": "Services you connect",
  "monitor.azure.cn": "Services you connect",
  "storage.googleapis.com": "Services you connect",
  "api.stripe.com": "Stripe",
  // Other networks the code knows; production uses Base Sepolia.
  "mainnet.base.org": "Base Sepolia",
  "ethereum-sepolia-rpc.publicnode.com": "Base Sepolia",
  "sepolia.etherscan.io": "Base Sepolia",
  "base-sepolia.g.alchemy.com": "Base Sepolia",
};

describe("new outside services", () => {
  it("can't appear in the gateway without being listed", () => {
    const listed = new Set(SERVICES.flatMap((s) => s.hosts ?? []));
    const names = SERVICES.map((s) => s.name);
    const missing: string[] = [];
    for (const dir of ["handlers", "services"]) {
      const base = `backend/api-gateway/src/${dir}`;
      for (const f of readdirSync(path.resolve(__dirname, "../..", base)).filter((n) => n.endsWith(".rs"))) {
        for (const h of hostsCalled(`${base}/${f}`)) {
          if (listed.has(h) || DOWNLOADS.includes(h) || NOT_RECIPIENTS.test(h) || names.includes(COVERED_BY_NAME[h])) continue;
          missing.push(`${h} (${dir}/${f})`);
        }
      }
    }
    expect(missing).toEqual([]);
  });
});

describe("where files are stored", () => {
  it("says uploads are on the Oracle server, where the gateway writes them", () => {
    expect(repo("docker-compose.gcp.yml")).toContain("uploads_data:/app/uploads");
    for (const p of [page.privacy, page.trust, page.subprocessors]) {
      expect(p).not.toMatch(/R2 for uploaded files|stores uploaded files \(R2\)|[Uu]ploaded files are stored on Cloudflare/);
    }
    expect(page.trust).toMatch(/Uploaded files are stored on the same server/);
  });
});

describe("data processing agreement", () => {
  it("covers each point GDPR Article 28(3) requires", () => {
    for (const re of [
      /documented instructions/, // (a)
      /confidential/, // (b)
      /Annex II/, // (c)
      /new subprocessor/, // (d)
      /rights? requests?/, // (e)
      /impact assessment/, // (f)
      /delete or return/, // (g)
      /audit/, // (h)
      /breaks? data protection law/, // the closing duty to warn
      /Subject matter/,
      /Duration/,
      /Categories of people/,
    ]) {
      expect(page.dpa).toMatch(re);
    }
  });

  it("states the agreed terms", () => {
    expect(page.dpa).toContain("within 48 hours of becoming aware");
    expect(page.dpa).toContain("at least 30 days before a new subprocessor");
    expect(page.dpa).toContain("return Customer Data within 30 days");
    expect(page.dpa).toContain("may audit once a year");
    expect(ANSWERS.find((a) => /data breaches/.test(a.q))!.detail).toContain(`${DPA_TERMS.breachHours} hours`);
    expect(page.dpa).toContain(`up to ${RETENTION.backups} more days`);
  });

  it("doesn't train on a signed customer's data by default", () => {
    expect(page.dpa).toContain("doesn't use Customer Data to train models unless Customer asks it to");
  });

  it("says links in emails are looked up, wherever the services are listed", () => {
    expect(page.subprocessors).toMatch(/up to five of its links are looked up/);
    expect(page.privacy).toMatch(/Up to five links from an email/);
    expect(repo("backend/analysis-engine/src/scanners/url_verdicts.rs")).toContain("EMAIL_LINKS_CHECKED: usize = 5");
  });

  it("describes team deletion, team export and error reports as the code does", () => {
    const all = Object.values(page).join(" ") + ANSWERS.map((a) => a.detail).join(" ");
    expect(all).not.toMatch(/doesn't delete its scans|no whole-team download|sent whole, so they can contain/);
    expect(page.dpa).toMatch(/Deleting a team in the service deletes its scans/);
    expect(page.dpa).toMatch(/download/);
    expect(page.subprocessors).toMatch(/never opens them/);
    expect(repo("backend/analysis-engine/src/queue/consumer.rs")).toContain("url_scanner.look_up(link)");
    expect(page.privacy).toMatch(/with email addresses, IP addresses and links removed/);
    expect(repo("backend/shared/src/observability/error_reporting.rs")).toContain("options.before_send = Some(");
  });

  it("fills in the EU clauses' choices", () => {
    expect(page.dpa).toContain("(EU) 2021/914");
    expect(page.dpa).toMatch(/Module Two/);
    expect(page.dpa).toMatch(/Module Three/);
    for (const c of ["Clause 7", "Clause 9(a)", "Clause 11(a)", "Clause 17", "Clause 18(b)"]) expect(page.dpa).toContain(c);
  });

  it("leaves the parties' names blank and says it isn't in force until signed", () => {
    expect(page.dpa).toContain("Full legal name");
    expect(page.dpa).toContain("once both sides have signed");
  });
});

describe("security questionnaire", () => {
  it("answers every CAIQ domain, and explains every answer", () => {
    expect(CAIQ_DOMAINS).toHaveLength(17);
    for (const d of CAIQ_DOMAINS) {
      expect(ANSWERS.filter((a) => a.domain === d.id).length, d.name).toBeGreaterThan(1);
    }
    for (const a of ANSWERS) expect(a.detail.length, a.q).toBeGreaterThan(20);
    expect(new Set(ANSWERS.map((a) => a.q)).size).toBe(ANSWERS.length);
  });

  it("doesn't hide what isn't in place", () => {
    const answer = (re: RegExp) => ANSWERS.find((a) => re.test(a.q))?.answer;
    expect(answer(/SOC 2/)).toBe("No");
    expect(answer(/penetration test/)).toBe("No");
    expect(answer(/second person/)).toBe("No");
  });
});

describe("legal pack pages", () => {
  it("are prerendered, routed and linked", () => {
    const paths = renderLegalPages().map((p) => p.path);
    const app = repo("frontend/client/src/App.tsx");
    const llms = repo("frontend/client/public/llms.txt");
    for (const p of ["dpa", "subprocessors", "security-questionnaire"]) {
      expect(paths).toContain(p);
      expect(app).toContain(`path="/${p}"`);
      expect(llms).toContain(`https://verdyx.dev/${p}`);
      expect(html.trust).toContain(`href="/${p}"`);
    }
    expect(html.privacy).toContain('href="/subprocessors"');
  });
});
