import { cn } from "@/lib/utils";
import { Detail, Eyebrow } from "@/components/grade-parts";
import {
  CATEGORY_TITLE,
  PRIORITIES,
  PRIORITY_LABEL,
  type Lead,
  type Priority,
  leadsByCategory,
  readAttackSurface,
} from "@/lib/attack-surface";

/** Like the grade, the score is neutral: it measures surface, not danger. */
function ScoreBlock({ score, priority }: { score: number; priority: Priority }) {
  return (
    <div
      role="img"
      aria-label={`Attack surface ${score} out of 100, ${PRIORITY_LABEL[priority]} priority`}
      className="flex h-20 w-20 shrink-0 select-none items-center justify-center border border-foreground font-display text-[2.75rem] font-medium leading-none tracking-[-0.04em] text-foreground sm:h-24 sm:w-24 sm:text-[3.25rem]"
      data-testid="attack-surface-score"
    >
      {score}
    </div>
  );
}

function PriorityScale({ priority }: { priority: Priority }) {
  return (
    <ol className="flex w-full max-w-[20rem] gap-1" aria-hidden>
      {PRIORITIES.map((p) => (
        <li key={p} className="flex-1">
          <span className={cn("block h-1.5", p === priority ? "bg-mark" : "bg-border")} />
          <span
            className={cn(
              "mt-1 block font-mono text-[11px]",
              p === priority ? "font-semibold text-foreground" : "text-muted-foreground",
            )}
          >
            {PRIORITY_LABEL[p]}
          </span>
        </li>
      ))}
    </ol>
  );
}

function TestFirst({ lead }: { lead: Lead }) {
  return (
    <li className="flex flex-col border border-border bg-background/40 p-4" data-testid="attack-surface-top">
      <div className="flex items-baseline justify-between gap-3">
        <span className="font-mono text-sm tabular-nums text-foreground">+{lead.points}</span>
        <span className="font-mono text-[11px] uppercase tracking-[0.08em] text-muted-foreground">
          {CATEGORY_TITLE[lead.category]}
        </span>
      </div>
      <p className="mt-2 text-[15px] font-medium leading-snug">{lead.title}</p>
      <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{lead.test}</p>
    </li>
  );
}

function LeadRow({ lead }: { lead: Lead }) {
  return (
    <li className="grid gap-3 py-4 md:grid-cols-[minmax(0,1fr)_minmax(0,1.4fr)] md:gap-8">
      <div className="min-w-0">
        <p className="flex items-baseline gap-2 text-[15px] font-medium leading-snug">
          <span className="font-mono text-xs tabular-nums text-muted-foreground">+{lead.points}</span>
          {lead.title}
        </p>
        {lead.evidence.length > 0 && (
          <ul className="mt-2 space-y-1">
            {lead.evidence.map((e) => (
              <li key={e} className="break-all bg-muted/40 px-2.5 py-1 font-mono text-xs leading-snug">
                {e}
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className="min-w-0">
        <Eyebrow>What to test</Eyebrow>
        <p className="mt-1.5 text-sm leading-relaxed text-foreground/90">{lead.test}</p>
        {lead.guide && <p className="mt-2 text-xs text-muted-foreground">OWASP testing guide: {lead.guide}</p>}
      </div>
    </li>
  );
}

/** The tester's view of the site: how much there is to test, and where to start. */
export function AttackSurfaceCard({ report }: { report: unknown }) {
  const a = readAttackSurface(report);
  if (!a) return null;
  const groups = leadsByCategory(a);

  return (
    <section
      className="border border-border bg-card/50"
      aria-labelledby="attack-surface-heading"
      data-testid="attack-surface"
    >
      <div className="grid gap-5 p-6 sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-8 sm:p-8">
        <ScoreBlock score={a.score} priority={a.priority} />
        <div className="min-w-0">
          <Eyebrow>Attack surface</Eyebrow>
          <h2 id="attack-surface-heading" className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
            {PRIORITY_LABEL[a.priority]} priority
          </h2>
          <p className="mt-1.5 text-sm text-foreground/90">{a.summary}</p>
          <p className="mt-1 text-sm text-muted-foreground">{a.label}</p>
          <div className="mt-4">
            <PriorityScale priority={a.priority} />
          </div>
        </div>
      </div>

      {a.top.length > 0 && (
        <div className="border-t border-border px-4 py-5 sm:px-8">
          <Eyebrow>Test first</Eyebrow>
          <ul className="mt-3 grid gap-3 md:grid-cols-3">
            {a.top.map((l) => (
              <TestFirst key={l.id} lead={l} />
            ))}
          </ul>
        </div>
      )}

      {groups.length > 0 && (
        <div className="divide-y divide-border border-t border-border">
          {groups.map((g) => (
            <Detail
              key={g.category}
              title={CATEGORY_TITLE[g.category]}
              summary={`${g.points} points · ${g.leads.length} ${g.leads.length === 1 ? "lead" : "leads"}`}
            >
              <ul className="divide-y divide-border">
                {g.leads.map((l) => (
                  <LeadRow key={l.id} lead={l} />
                ))}
              </ul>
            </Detail>
          ))}
        </div>
      )}
      {a.leads.length === 0 && (
        <p className="border-t border-border px-4 py-5 text-sm text-muted-foreground sm:px-8">
          No sign-in, inputs, APIs or exposed services were seen on this page.
        </p>
      )}
    </section>
  );
}
