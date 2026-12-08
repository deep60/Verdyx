import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { ApkAuditCard } from "@/components/apk-audit-card";
import { APK_ENGINE_NAME } from "@/components/apk-forensics-panel";
import type { ApiAnalysis } from "@/lib/api-types";
import {
  certificateSummary,
  findAuditAnalysis,
  hasAuditAnalysis,
  IOS_ENGINE_NAME,
  networkSummary,
  readAudit,
  severityCounts,
  trackerGroups,
  trackerSummary,
} from "@/lib/apk-audit";

const LABEL = "Static check, not a MASVS certification";

const finding = (id: string, severity: string, extra: Record<string, unknown> = {}) => ({
  id,
  title: `Finding ${id}`,
  severity,
  masvs: "MASVS-STORAGE",
  risk: `Risk of ${id}`,
  fix: `Fix for ${id}`,
  evidence: [`evidence of ${id}`],
  ...extra,
});

const audit = (extra: Record<string, unknown> = {}) => ({
  grade: "C",
  score: 71,
  label: LABEL,
  note: null,
  findings: [finding("a", "low"), finding("b", "high"), finding("c", "info"), finding("d", "medium")],
  certificate: {
    subject: "CN=Acme",
    issuer: "CN=Acme",
    notBefore: "2021-03-02",
    notAfter: "2051-03-02",
    keyAlgorithm: "RSA",
    keyBits: 2048,
    signatureAlgorithm: "SHA256withRSA",
    sha256: "ab12",
    schemes: ["v2", "v3"],
    debug: false,
    expired: false,
  },
  network: { cleartextBase: true, cleartextDomains: ["old.example"], userCasOutsideDebug: false, pinnedDomains: ["api.example"] },
  trackers: [
    { name: "Firebase Analytics", category: "analytics" },
    { name: "AppsFlyer", category: "attribution" },
    { name: "Mixpanel", category: "analytics" },
  ],
  ...extra,
});

const apk = (metadata: Record<string, unknown>): ApiAnalysis[] => [
  { id: "1", engine: { name: "YARA Engine" } },
  { id: "2", engine: { name: APK_ENGINE_NAME }, metadata },
];

describe("readAudit", () => {
  it("tells an audit, an error and no audit apart", () => {
    expect(readAudit({ audit: audit() }).kind).toBe("audit");
    expect(readAudit({ auditError: "the security audit could not finish" })).toEqual({
      kind: "error",
      message: "the security audit could not finish",
    });
    expect(readAudit({ package: "com.x" }).kind).toBe("absent");
    expect(readAudit(undefined).kind).toBe("absent");
    expect(readAudit([]).kind).toBe("absent");
  });

  it("puts the worst findings first and keeps the engine's order within a severity", () => {
    const s = readAudit({
      audit: audit({ findings: [finding("a", "low"), finding("b", "high"), finding("c", "low"), finding("d", "medium")] }),
    });
    if (s.kind !== "audit") throw new Error("expected an audit");
    expect(s.audit.findings.map((f) => f.id)).toEqual(["b", "d", "a", "c"]);
  });

  it("does not trust what it is given", () => {
    const s = readAudit({
      audit: {
        grade: "Z",
        score: "high",
        findings: [finding("a", "catastrophic"), { id: "no-title" }, "junk", null],
        trackers: [{ name: "X" }, { category: "no name" }, 3],
        certificate: "not an object",
        network: [],
      },
    });
    if (s.kind !== "audit") throw new Error("expected an audit");
    expect(s.audit.grade).toBeNull();
    expect(s.audit.score).toBeNull();
    expect(s.audit.label).toBe(LABEL);
    expect(s.audit.findings.map((f) => [f.id, f.severity])).toEqual([["a", "info"]]);
    expect(s.audit.trackers).toEqual([{ name: "X", category: "other" }]);
    expect(s.audit.certificate).toBeNull();
    expect(s.audit.network).toBeNull();
  });
});

describe("audit summaries", () => {
  const s = readAudit({ audit: audit() });
  if (s.kind !== "audit") throw new Error("expected an audit");
  const a = s.audit;

  it("counts findings by severity", () => {
    expect(severityCounts(a.findings)).toEqual({ high: 1, medium: 1, low: 1, info: 1 });
  });

  it("sums up the certificate, and flags a debug or expired one", () => {
    expect(certificateSummary(a.certificate!)).toBe("RSA 2048 · valid to 2051-03-02 · v2, v3");
    expect(certificateSummary({ ...a.certificate!, debug: true, expired: true })).toBe(
      "Debug certificate · RSA 2048 · expired 2051-03-02 · v2, v3",
    );
  });

  it("sums up the network config", () => {
    expect(networkSummary(a.network!)).toBe("Unencrypted traffic allowed · 1 pinned domain");
    expect(networkSummary({ cleartextBase: null, cleartextDomains: ["a", "b"], userCasOutsideDebug: true, pinnedDomains: [] })).toBe(
      "Unencrypted allowed for 2 domains · trusts user-installed CAs",
    );
    expect(networkSummary({ cleartextBase: false, cleartextDomains: [], userCasOutsideDebug: false, pinnedDomains: [] })).toBe(
      "Unencrypted traffic blocked",
    );
  });

  it("groups trackers by category, biggest group first", () => {
    expect(trackerGroups(a.trackers)).toEqual([
      { category: "analytics", names: ["Firebase Analytics", "Mixpanel"] },
      { category: "attribution", names: ["AppsFlyer"] },
    ]);
    expect(trackerSummary(a.trackers)).toBe("3 · 2 analytics, 1 attribution");
    expect(trackerSummary([])).toBe("None found");
  });
});

describe("ApkAuditCard", () => {
  const render = (analyses: ApiAnalysis[]) => renderToStaticMarkup(<ApkAuditCard analyses={analyses} />);

  it("shows the grade, the label and that the verdict is untouched", () => {
    const html = render(apk({ audit: audit() }));
    expect(html).toContain("Grade C · 71 of 100");
    expect(html).toContain('aria-label="Grade C, 71 out of 100"');
    expect(html).toContain(LABEL);
    expect(html).toContain("It doesn&#x27;t change the verdict");
  });

  it("opens the worst finding and lists the rest closed, worst first", () => {
    const html = render(apk({ audit: audit() }));
    expect(html.indexOf("Finding b")).toBeLessThan(html.indexOf("Finding d"));
    expect(html.indexOf("Finding d")).toBeLessThan(html.indexOf("Finding a"));
    expect(html.indexOf("Finding a")).toBeLessThan(html.indexOf("Finding c"));
    expect(html).toContain('aria-expanded="true"');
    expect(html.match(/data-testid="audit-finding"/g)).toHaveLength(4);
  });

  it("shows five findings and offers the rest", () => {
    const many = Array.from({ length: 8 }, (_, i) => finding(`f${i}`, "low"));
    const html = render(apk({ audit: audit({ findings: many }) }));
    expect(html.match(/data-testid="audit-finding"/g)).toHaveLength(5);
    expect(html).toContain("Show 3 more findings");
  });

  it("says so when nothing was found", () => {
    const html = render(apk({ audit: audit({ grade: "A", score: 98, findings: [] }) }));
    expect(html).toContain("Grade A");
    expect(html).toContain("No findings.");
    expect(html).toContain("None of the checks we run found anything");
  });

  it("explains an app it could not grade, and does not claim it has no trackers", () => {
    const html = render(
      apk({
        audit: audit({ grade: null, score: null, note: "The manifest is damaged.", trackers: [], findings: [] }),
      }),
    );
    expect(html).toContain("Not graded");
    expect(html).toContain("The manifest is damaged.");
    expect(html).not.toContain("None found");
  });

  it("says plainly when there is no audit, or it failed", () => {
    expect(render(apk({ package: "com.x" }))).toContain('data-testid="audit-absent"');
    const failed = render(apk({ auditError: "the security audit could not finish" }));
    expect(failed).toContain('data-testid="audit-error"');
    expect(failed).toContain("isn&#x27;t affected");
  });

  it("draws nothing for a scan without the Android analyzer", () => {
    expect(render([{ id: "1", engine: { name: "YARA Engine" } }])).toBe("");
  });

  it("renders the card for an iOS app", () => {
    const html = render([
      { id: "1", engine: { name: "YARA Engine" } },
      {
        id: "2",
        engine: { name: IOS_ENGINE_NAME },
        metadata: {
          audit: audit({
            platform: "ios",
            grade: "B",
            score: 80,
            findings: [finding("debuggable", "high"), finding("distribution", "info")],
            certificate: { ...audit().certificate, schemes: [] },
            network: null,
          }),
        },
      },
    ]);
    expect(html).toContain("Finding debuggable");
    expect(html).toContain('aria-label="Grade B, 80 out of 100"');
    expect(html).not.toContain("Signing schemes");
    expect(html).not.toContain("Network security");
  });
});

describe("iOS audits", () => {
  it("reads the platform, defaulting to android", () => {
    const ios = readAudit({ audit: audit({ platform: "ios" }) });
    expect(ios.kind === "audit" && ios.audit.platform).toBe("ios");
    const old = readAudit({ audit: audit() });
    expect(old.kind === "audit" && old.audit.platform).toBe("android");
    const odd = readAudit({ audit: audit({ platform: "windows" }) });
    expect(odd.kind === "audit" && odd.audit.platform).toBe("android");
  });

  it("finds the audit on the iOS engine", () => {
    const ios: ApiAnalysis = { id: "2", engine: { name: IOS_ENGINE_NAME }, metadata: { audit: audit() } };
    expect(findAuditAnalysis([{ id: "1", engine: { name: "YARA Engine" } }, ios])).toBe(ios);
    expect(hasAuditAnalysis([ios])).toBe(true);
    expect(hasAuditAnalysis(apk({}))).toBe(true);
    expect(hasAuditAnalysis([{ id: "1", engine: { name: "YARA Engine" } }])).toBe(false);
  });
});
