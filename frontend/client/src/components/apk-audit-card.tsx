import type { ApiAnalysis } from "@/lib/api-types";
import { cn } from "@/lib/utils";
import {
  type Audit,
  certificateSummary,
  findAuditAnalysis,
  networkSummary,
  readAudit,
  trackerGroups,
  trackerSummary,
} from "@/lib/apk-audit";
import { Detail, Eyebrow, Findings, GradeBlock, GradeScale, SeverityCounts } from "@/components/grade-parts";

// ─── App details ────────────────────────────────────────────────

function Facts({ rows }: { rows: [string, React.ReactNode][] }) {
  return (
    <dl className="divide-y divide-border border-y border-border text-sm">
      {rows
        .filter(([, v]) => v !== "" && v !== null)
        .map(([k, v]) => (
          <div key={k} className="grid gap-x-6 gap-y-0.5 py-2 sm:grid-cols-[9rem_minmax(0,1fr)]">
            <dt className="text-muted-foreground">{k}</dt>
            <dd className="break-words text-foreground/90">{v}</dd>
          </div>
        ))}
    </dl>
  );
}

function Pill({ children, tone }: { children: React.ReactNode; tone?: "warn" }) {
  return (
    <span
      className={cn(
        "ml-2 inline-block border px-1.5 py-px align-middle font-mono text-[11px] uppercase tracking-[0.06em]",
        tone === "warn" ? "border-warning/50 text-warning" : "border-border text-muted-foreground",
      )}
    >
      {children}
    </span>
  );
}

function List({ items }: { items: string[] }) {
  return (
    <ul className="space-y-0.5">
      {items.map((i) => (
        <li key={i} className="break-all font-mono text-xs">
          {i}
        </li>
      ))}
    </ul>
  );
}

function Details({ audit }: { audit: Audit }) {
  const c = audit.certificate;
  const n = audit.network;
  return (
    <div className="divide-y divide-border border-t border-border">
      {c && (
        <Detail title="Signing certificate" summary={certificateSummary(c)}>
          <Facts
            rows={[
              ["Subject", c.subject],
              ["Issuer", c.issuer],
              [
                "Valid",
                <>
                  {c.notBefore} to {c.notAfter}
                  {c.expired && <Pill tone="warn">Expired</Pill>}
                </>,
              ],
              [
                "Key",
                <>
                  {[c.keyAlgorithm, c.keyBits ? `${c.keyBits}-bit` : ""].filter(Boolean).join(" ")}
                  {c.debug && <Pill tone="warn">Android debug certificate</Pill>}
                </>,
              ],
              ["Signature", c.signatureAlgorithm],
              ["Signing schemes", c.schemes.join(", ")],
              ["SHA-256", c.sha256 && <span className="break-all font-mono text-xs">{c.sha256}</span>],
            ]}
          />
        </Detail>
      )}
      {n && (
        <Detail title="Network security" summary={networkSummary(n)}>
          <Facts
            rows={[
              [
                "Unencrypted traffic",
                n.cleartextBase === true
                  ? "Allowed for the whole app"
                  : n.cleartextBase === false
                    ? "Blocked"
                    : "Not set in the config",
              ],
              ["Allowed for domains", n.cleartextDomains.length > 0 ? <List items={n.cleartextDomains} /> : ""],
              ["User-installed CAs", n.userCasOutsideDebug ? "Trusted outside debug builds" : "Not trusted"],
              ["Pinned domains", n.pinnedDomains.length > 0 ? <List items={n.pinnedDomains} /> : "None"],
            ]}
          />
        </Detail>
      )}
      {/* "None found" only means something when the app could be read. */}
      {(audit.trackers.length > 0 || audit.grade !== null) && (
        <Detail title="Trackers" summary={trackerSummary(audit.trackers)}>
          {audit.trackers.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              None of about 40 widely used analytics, advertising and attribution SDKs were found in the code.
            </p>
          ) : (
            <dl className="divide-y divide-border border-y border-border text-sm">
              {trackerGroups(audit.trackers).map((g) => (
                <div key={g.category} className="grid gap-x-6 gap-y-0.5 py-2 sm:grid-cols-[9rem_minmax(0,1fr)]">
                  <dt className="capitalize text-muted-foreground">{g.category}</dt>
                  <dd>{g.names.join(", ")}</dd>
                </div>
              ))}
            </dl>
          )}
        </Detail>
      )}
    </div>
  );
}

// ─── The card ───────────────────────────────────────────────────

export function ApkAuditCard({ analyses }: { analyses: ApiAnalysis[] }) {
  const apk = findAuditAnalysis(analyses);
  if (!apk) return null;
  const state = readAudit(apk.metadata);

  if (state.kind === "absent") {
    return (
      <p
        className="mb-8 border border-border bg-card/50 px-4 py-3 text-sm text-muted-foreground"
        data-testid="audit-absent"
      >
        No security audit on this scan. Only scans made after audits were added include one.
      </p>
    );
  }
  if (state.kind === "error") {
    return (
      <p
        className="mb-8 border border-border bg-card/50 px-4 py-3 text-sm text-muted-foreground"
        data-testid="audit-error"
      >
        The security audit couldn&apos;t finish for this app. The verdict above isn&apos;t affected.
      </p>
    );
  }

  const { audit } = state;
  const heading = audit.grade
    ? `Grade ${audit.grade}${audit.score !== null ? ` · ${audit.score} of 100` : ""}`
    : "Not graded";

  return (
    <section className="mb-8 border border-border bg-card/50" aria-labelledby="audit-heading" data-testid="apk-audit">
      <div className="grid gap-5 p-6 sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-8 sm:p-8">
        <GradeBlock grade={audit.grade} score={audit.score} testId="audit-grade" />
        <div className="min-w-0">
          <Eyebrow>Security audit</Eyebrow>
          <h2 id="audit-heading" className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
            {heading}
          </h2>
          <p className="mt-1.5 text-sm text-muted-foreground">
            {audit.note ? `${audit.note} ` : ""}
            {audit.label}. It shows how the app is built and what it does with data. It doesn&apos;t change the verdict.
          </p>
          <div className="mt-4 space-y-4">
            {audit.grade && <GradeScale grade={audit.grade} />}
            <SeverityCounts findings={audit.findings} />
          </div>
        </div>
      </div>
      <Findings
        findings={audit.findings.map((f) => ({ ...f, tag: f.masvs }))}
        emptyText="None of the checks we run found anything to report on this app."
      />
      <Details audit={audit} />
    </section>
  );
}
