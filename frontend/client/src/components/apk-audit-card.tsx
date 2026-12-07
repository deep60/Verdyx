import { useId, useState } from "react";
import { ChevronDown } from "lucide-react";
import type { ApiAnalysis } from "@/lib/api-types";
import { cn } from "@/lib/utils";
import {
  GRADES,
  SEVERITIES,
  SEVERITY_LABEL,
  type Audit,
  type AuditFinding,
  type AuditSeverity,
  certificateSummary,
  networkSummary,
  readAudit,
  severityCounts,
  trackerGroups,
  trackerSummary,
} from "@/lib/apk-audit";
import { APK_ENGINE_NAME } from "@/components/apk-forensics-panel";

/** Findings shown before "Show all". */
const FIRST_FINDINGS = 5;

const DOT: Record<AuditSeverity, string> = {
  high: "bg-destructive",
  medium: "bg-warning",
  low: "bg-muted-foreground",
  info: "border border-muted-foreground bg-transparent",
};

const TEXT: Record<AuditSeverity, string> = {
  high: "text-destructive",
  medium: "text-warning",
  low: "text-muted-foreground",
  info: "text-muted-foreground",
};

function Eyebrow({ children }: { children: React.ReactNode }) {
  return <p className="font-mono text-[11px] uppercase tracking-[0.12em] text-muted-foreground">{children}</p>;
}

/** Rows open and close with a height change that reduced-motion users don't get. */
function Reveal({ open, id, children }: { open: boolean; id: string; children: React.ReactNode }) {
  return (
    <div
      id={id}
      aria-hidden={!open}
      className={cn(
        "grid transition-[grid-template-rows] duration-200 ease-expo-out motion-reduce:transition-none",
        open ? "grid-rows-[1fr]" : "grid-rows-[0fr]",
      )}
    >
      <div className="overflow-hidden">{children}</div>
    </div>
  );
}

// ─── Header ─────────────────────────────────────────────────────

/**
 * The grade is neutral on purpose. Red, amber and green already mean the
 * malware verdict on this page; a quality grade must not borrow them.
 */
function GradeBlock({ audit }: { audit: Audit }) {
  const label = audit.grade
    ? `Grade ${audit.grade}${audit.score !== null ? `, ${audit.score} out of 100` : ""}`
    : "Not graded";
  return (
    <div
      role="img"
      aria-label={label}
      className="flex h-20 w-20 shrink-0 select-none items-center justify-center bg-foreground font-display text-[3.5rem] font-medium leading-none tracking-[-0.04em] text-background sm:h-24 sm:w-24 sm:text-[4rem]"
      data-testid="audit-grade"
    >
      {audit.grade ?? "–"}
    </div>
  );
}

function GradeScale({ grade }: { grade: Audit["grade"] }) {
  return (
    <ol className="flex w-full max-w-[17rem] gap-1" aria-hidden>
      {GRADES.map((g) => (
        <li key={g} className="flex-1">
          <span className={cn("block h-1.5", g === grade ? "bg-mark" : "bg-border")} />
          <span
            className={cn(
              "mt-1 block font-mono text-[11px]",
              g === grade ? "font-semibold text-foreground" : "text-muted-foreground",
            )}
          >
            {g}
          </span>
        </li>
      ))}
    </ol>
  );
}

function SeverityCounts({ findings }: { findings: AuditFinding[] }) {
  const counts = severityCounts(findings);
  const shown = SEVERITIES.filter((s) => counts[s] > 0);
  if (shown.length === 0) return <p className="text-sm text-muted-foreground">No findings.</p>;
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1.5 text-sm" aria-label="Findings by severity">
      {shown.map((s) => (
        <li key={s} className="inline-flex items-center gap-1.5">
          <span className={cn("h-2 w-2 shrink-0 rounded-full", DOT[s])} aria-hidden />
          <span className="font-mono tabular-nums">{counts[s]}</span>
          <span className="text-muted-foreground">{SEVERITY_LABEL[s].toLowerCase()}</span>
        </li>
      ))}
    </ul>
  );
}

// ─── Findings ───────────────────────────────────────────────────

function FindingRow({ f, open, onToggle }: { f: AuditFinding; open: boolean; onToggle: () => void }) {
  const panel = useId();
  return (
    <li data-testid="audit-finding">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={panel}
        className="flex min-h-12 w-full items-start gap-3 px-4 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:bg-muted/30 sm:px-8"
      >
        <span className={cn("mt-[0.45rem] h-2 w-2 shrink-0 rounded-full", DOT[f.severity])} aria-hidden />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-baseline gap-x-3 gap-y-0.5">
            <span className={cn("font-mono text-[11px] uppercase tracking-[0.08em]", TEXT[f.severity])}>
              {SEVERITY_LABEL[f.severity]}
            </span>
            {f.masvs && <span className="font-mono text-[11px] text-muted-foreground">{f.masvs}</span>}
          </span>
          <span className="mt-0.5 block text-[15px] font-medium leading-snug text-foreground">{f.title}</span>
        </span>
        <ChevronDown
          className={cn(
            "mt-1 h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-200 motion-reduce:transition-none",
            open && "rotate-180",
          )}
          aria-hidden
        />
      </button>
      <Reveal open={open} id={panel}>
        <div className="grid gap-5 px-4 pb-5 pl-[2.25rem] sm:px-8 sm:pl-[3.25rem] md:grid-cols-2 md:gap-8">
          {f.risk && (
            <div>
              <Eyebrow>What it means</Eyebrow>
              <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">{f.risk}</p>
            </div>
          )}
          {f.fix && (
            <div>
              <Eyebrow>How to fix it</Eyebrow>
              <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">{f.fix}</p>
            </div>
          )}
          {f.evidence.length > 0 && (
            <div className="md:col-span-2">
              <Eyebrow>Evidence</Eyebrow>
              <ul className="mt-1.5 space-y-1">
                {f.evidence.map((e) => (
                  <li key={e} className="break-all bg-muted/40 px-2.5 py-1.5 font-mono text-xs leading-snug">
                    {e}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </div>
      </Reveal>
    </li>
  );
}

function Findings({ findings }: { findings: AuditFinding[] }) {
  const [openId, setOpenId] = useState<string | null>(findings[0]?.id ?? null);
  const [all, setAll] = useState(false);
  const shown = all ? findings : findings.slice(0, FIRST_FINDINGS);
  const hidden = findings.length - shown.length;
  if (findings.length === 0) {
    return (
      <p className="border-t border-border px-4 py-5 text-sm text-muted-foreground sm:px-8">
        None of the checks we run found anything to report on this app.
      </p>
    );
  }
  return (
    <div className="border-t border-border">
      <ul className="divide-y divide-border">
        {shown.map((f) => (
          <FindingRow
            key={f.id + f.title}
            f={f}
            open={openId === f.id}
            onToggle={() => setOpenId((p) => (p === f.id ? null : f.id))}
          />
        ))}
      </ul>
      {findings.length > FIRST_FINDINGS && (
        <button
          type="button"
          onClick={() => setAll((v) => !v)}
          className="w-full border-t border-border px-4 py-3 text-left text-sm text-muted-foreground underline-offset-4 transition-colors hover:text-foreground hover:underline sm:px-8"
        >
          {all ? "Show fewer findings" : `Show ${hidden} more ${hidden === 1 ? "finding" : "findings"}`}
        </button>
      )}
    </div>
  );
}

// ─── App details ────────────────────────────────────────────────

function Detail({ title, summary, children }: { title: string; summary: string; children: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const panel = useId();
  return (
    <div>
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-controls={panel}
        className="flex min-h-12 w-full items-center gap-3 px-4 py-3 text-left transition-colors hover:bg-muted/30 focus-visible:bg-muted/30 sm:px-8"
      >
        <span className="min-w-0 flex-1 sm:flex sm:items-center sm:gap-3">
          <span className="block text-sm font-medium sm:w-44 sm:shrink-0">{title}</span>
          <span className="mt-0.5 block text-sm text-muted-foreground sm:mt-0 sm:min-w-0 sm:flex-1 sm:truncate">
            {summary}
          </span>
        </span>
        <ChevronDown
          className={cn(
            "h-4 w-4 shrink-0 text-muted-foreground transition-transform duration-200 motion-reduce:transition-none",
            open && "rotate-180",
          )}
          aria-hidden
        />
      </button>
      <Reveal open={open} id={panel}>
        <div className="px-4 pb-5 sm:px-8">{children}</div>
      </Reveal>
    </div>
  );
}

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
  const apk = analyses.find((a) => a.engine?.name === APK_ENGINE_NAME);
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
        <GradeBlock audit={audit} />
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
      <Findings findings={audit.findings} />
      <Details audit={audit} />
    </section>
  );
}
