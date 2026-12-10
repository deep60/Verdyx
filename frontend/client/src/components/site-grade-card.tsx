import { Detail, Eyebrow, Findings, GradeBlock, GradeScale, SeverityCounts } from "@/components/grade-parts";
import { fixSummary, readSiteGrade } from "@/lib/site-grade";

/** The website's security grade, A to F, with a fix for every finding. */
export function SiteGradeCard({ report }: { report: unknown }) {
  const g = readSiteGrade(report);
  if (!g) return null;

  const heading = g.grade ? `Grade ${g.grade}${g.score !== null ? ` · ${g.score} of 100` : ""}` : "Not graded";

  return (
    <section className="border border-border bg-card/50" aria-labelledby="site-grade-heading" data-testid="site-grade">
      <div className="grid gap-5 p-6 sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-8 sm:p-8">
        <GradeBlock grade={g.grade} score={g.score} testId="site-grade-letter" />
        <div className="min-w-0">
          <Eyebrow>Website security</Eyebrow>
          <h2 id="site-grade-heading" className="mt-1 text-2xl font-medium tracking-[-0.03em] sm:text-3xl">
            {heading}
          </h2>
          <p className="mt-1.5 text-sm text-muted-foreground">
            {g.note ? `${g.note} ` : ""}
            {g.label}
          </p>
          {g.grade && (
            <div className="mt-4 space-y-4">
              <GradeScale grade={g.grade} />
              <SeverityCounts findings={g.findings} />
            </div>
          )}
        </div>
      </div>
      {(g.grade || g.findings.length > 0) && (
        <Findings
          findings={g.findings}
          emptyText="Every check passed. Nothing to fix."
          testId="site-grade-finding"
        />
      )}
      {(g.passed.length > 0 || g.notChecked.length > 0) && (
        <div className="divide-y divide-border border-t border-border">
          {g.passed.length > 0 && (
            <Detail title="What's already right" summary={`${g.passed.length} checks passed · ${fixSummary(g.findings)}`}>
              <ul className="space-y-1 text-sm">
                {g.passed.map((p) => (
                  <li key={p} className="flex gap-2">
                    <span className="text-muted-foreground" aria-hidden>
                      ✓
                    </span>
                    <span>{p}</span>
                  </li>
                ))}
              </ul>
            </Detail>
          )}
          {g.notChecked.length > 0 && (
            <Detail
              title="Not checked"
              summary={`${g.notChecked.length} ${g.notChecked.length === 1 ? "check" : "checks"} couldn't run, so they don't count either way`}
            >
              <ul className="space-y-1 text-sm text-muted-foreground">
                {g.notChecked.map((n) => (
                  <li key={n.id}>{n.reason}</li>
                ))}
              </ul>
            </Detail>
          )}
        </div>
      )}
    </section>
  );
}
