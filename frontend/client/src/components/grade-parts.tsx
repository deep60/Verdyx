/**
 * Pieces shared by the A–F grade cards: the Android/iOS security audit and
 * the website security grade. Same look, same severities, same scoring.
 */
import { useId, useState } from "react";
import { ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { GRADES, SEVERITIES, SEVERITY_LABEL, type AuditSeverity, type Grade } from "@/lib/apk-audit";

/** One finding, as either card shows it. */
export interface GradeFinding {
  id: string;
  title: string;
  severity: AuditSeverity;
  /** A short tag shown beside the severity, e.g. MASVS-NETWORK or "headers". */
  tag?: string;
  risk: string;
  fix: string;
  evidence: string[];
}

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

export function Eyebrow({ children }: { children: React.ReactNode }) {
  return <p className="font-mono text-[11px] uppercase tracking-[0.12em] text-muted-foreground">{children}</p>;
}

/** Rows open and close with a height change that reduced-motion users don't get. */
export function Reveal({ open, id, children }: { open: boolean; id: string; children: React.ReactNode }) {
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

/**
 * The grade is neutral on purpose. Red, amber and green already mean the
 * malware verdict on these pages; a quality grade must not borrow them.
 */
export function GradeBlock({ grade, score, testId }: { grade: Grade | null; score: number | null; testId: string }) {
  const label = grade ? `Grade ${grade}${score !== null ? `, ${score} out of 100` : ""}` : "Not graded";
  return (
    <div
      role="img"
      aria-label={label}
      className="flex h-20 w-20 shrink-0 select-none items-center justify-center bg-foreground font-display text-[3.5rem] font-medium leading-none tracking-[-0.04em] text-background sm:h-24 sm:w-24 sm:text-[4rem]"
      data-testid={testId}
    >
      {grade ?? "–"}
    </div>
  );
}

export function GradeScale({ grade }: { grade: Grade | null }) {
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

export function SeverityCounts({ findings }: { findings: { severity: AuditSeverity }[] }) {
  const counts: Record<AuditSeverity, number> = { high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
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

/** Text where `backticked` parts are code, such as a header to send. */
function WithCode({ text }: { text: string }) {
  const parts = text.split("`");
  return (
    <>
      {parts.map((part, i) =>
        i % 2 === 1 && i < parts.length - 1 ? (
          <code key={i} className="break-all bg-muted/50 px-1 py-px font-mono text-[0.85em]">
            {part}
          </code>
        ) : (
          <span key={i}>{i % 2 === 1 ? `\`${part}` : part}</span>
        ),
      )}
    </>
  );
}

function FindingRow({
  f,
  open,
  onToggle,
  testId,
}: {
  f: GradeFinding;
  open: boolean;
  onToggle: () => void;
  testId: string;
}) {
  const panel = useId();
  return (
    <li data-testid={testId}>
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
            {f.tag && <span className="font-mono text-[11px] text-muted-foreground">{f.tag}</span>}
          </span>
          <span className="mt-0.5 block text-[15px] font-medium leading-snug text-foreground">
            <WithCode text={f.title} />
          </span>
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
              <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">
                <WithCode text={f.risk} />
              </p>
            </div>
          )}
          {f.fix && (
            <div>
              <Eyebrow>How to fix it</Eyebrow>
              <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">
                <WithCode text={f.fix} />
              </p>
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

export function Findings({
  findings,
  emptyText,
  testId = "audit-finding",
}: {
  findings: GradeFinding[];
  emptyText: string;
  testId?: string;
}) {
  const [openId, setOpenId] = useState<string | null>(findings[0]?.id ?? null);
  const [all, setAll] = useState(false);
  const shown = all ? findings : findings.slice(0, FIRST_FINDINGS);
  const hidden = findings.length - shown.length;
  if (findings.length === 0) {
    return <p className="border-t border-border px-4 py-5 text-sm text-muted-foreground sm:px-8">{emptyText}</p>;
  }
  return (
    <div className="border-t border-border">
      <ul className="divide-y divide-border">
        {shown.map((f) => (
          <FindingRow
            key={f.id + f.title}
            f={f}
            testId={testId}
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

/** A section that opens to show more, with a one-line summary when closed. */
export function Detail({ title, summary, children }: { title: string; summary: string; children: React.ReactNode }) {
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
