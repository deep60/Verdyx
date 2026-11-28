import { useQuery } from "@tanstack/react-query";
import { Navigation } from "@/components/navigation";
import { Footer } from "@/components/footer";
import { SEO } from "@/components/seo";
import {
  COMPONENT_STATE,
  IMPACT_LABEL,
  INCIDENT_STATUS_LABEL,
  OVERALL,
  REFRESH_MS,
  STATUS_QUERY,
  TONE_CLASS,
  affected,
  dayTone,
  formatDay,
  formatDuration,
  formatTime,
  formatUptime,
  type Incident,
  type StatusComponent,
  type StatusData,
} from "@/lib/status";

function Dot({ tone }: { tone: keyof typeof TONE_CLASS }) {
  return <span aria-hidden className={`inline-block h-2.5 w-2.5 shrink-0 rounded-full ${TONE_CLASS[tone].bg}`} />;
}

function Banner({ data, unreachable }: { data?: StatusData; unreachable: boolean }) {
  // The page is served separately from the API, so it still loads, and says
  // so, when the API doesn't answer.
  const { text, tone } = unreachable
    ? { text: "We can't reach Verdyx right now", tone: "danger" as const }
    : data
      ? OVERALL[data.status]
      : { text: "Checking…", tone: "muted" as const };
  return (
    <div
      className={`flex items-center gap-3 border ${TONE_CLASS[tone].border} bg-card/50 p-5`}
      role="status"
      data-testid="status-banner"
    >
      <Dot tone={tone} />
      <p className="text-lg font-medium text-foreground">{text}</p>
      {data && !unreachable && (
        <p className="ml-auto hidden text-xs text-muted-foreground sm:block">Updated {formatTime(data.updatedAt)}</p>
      )}
    </div>
  );
}

function IncidentCard({ incident, components }: { incident: Incident; components: StatusComponent[] }) {
  const tone =
    incident.impact === "maintenance" ? "info" : incident.impact === "major" ? "danger" : ("warning" as const);
  const resolved = incident.status === "resolved";
  return (
    <article className={`border ${resolved ? "border-border" : TONE_CLASS[tone].border} bg-card/50 p-5`}>
      <header className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h3 className="font-medium text-foreground">{incident.title}</h3>
        <span className={`text-xs ${resolved ? "text-muted-foreground" : TONE_CLASS[tone].text}`}>
          {IMPACT_LABEL[incident.impact]} · {INCIDENT_STATUS_LABEL[incident.status]}
        </span>
      </header>
      <p className="mt-1 text-xs text-muted-foreground">
        {affected(incident.components, components)} · {incident.status === "scheduled" ? "Starts" : "Started"}{" "}
        {formatTime(incident.startsAt)}
        {incident.resolvedAt && <> · Lasted {formatDuration(incident.startsAt, incident.resolvedAt)}</>}
      </p>
      <ol className="mt-4 space-y-3 border-l border-border pl-4">
        {incident.updates.map((u, i) => (
          <li key={`${u.at}-${i}`}>
            <p className="text-xs text-muted-foreground">
              <span className="font-medium text-foreground">{INCIDENT_STATUS_LABEL[u.status]}</span> · {formatTime(u.at)}
            </p>
            <p className="mt-1 whitespace-pre-line text-sm">{u.message}</p>
          </li>
        ))}
      </ol>
    </article>
  );
}

function ComponentRow({ c }: { c: StatusComponent }) {
  const state = COMPONENT_STATE[c.status];
  const measured = c.days.filter((d) => d.uptime !== null).length;
  return (
    <li className="p-5" data-testid={`component-${c.id}`}>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <Dot tone={state.tone} />
        <h3 className="font-medium text-foreground">{c.name}</h3>
        <span className={`text-sm ${TONE_CLASS[state.tone].text}`}>{state.text}</span>
        <span className="ml-auto text-xs text-muted-foreground">
          This month {formatUptime(c.uptimeMonth)} · 90 days {formatUptime(c.uptime90)}
        </span>
      </div>
      <div
        className="mt-3 flex h-8 items-stretch gap-[2px]"
        role="img"
        aria-label={`${c.name}: ${formatUptime(c.uptime90)} uptime over the last 90 days (${measured} days measured)`}
      >
        {c.days.map((d, i) => (
          <span
            key={d.date}
            title={`${formatDay(d.date)}: ${d.uptime === null ? "no data" : formatUptime(d.uptime)}`}
            // Phones show the last 30 days; 90 bars would be under 2px each.
            className={`min-w-0 flex-1 rounded-[1px] ${TONE_CLASS[dayTone(d.uptime)].bg} ${d.uptime === null ? "opacity-40" : ""} ${i < c.days.length - 30 ? "hidden sm:block" : ""}`}
          />
        ))}
      </div>
      <div className="mt-1 flex justify-between text-[11px] text-muted-foreground">
        <span>
          <span className="sm:hidden">30 days ago</span>
          <span className="hidden sm:inline">90 days ago</span>
        </span>
        <span>Today</span>
      </div>
    </li>
  );
}

/** The page's content, given what /api/status returned. */
export function StatusView({ data, unreachable }: { data?: StatusData; unreachable: boolean }) {
  const components = data?.components ?? [];
  const { active = [], scheduled = [], recent = [] } = data?.incidents ?? {};
  return (
    <div className="space-y-10">
      <Banner data={data} unreachable={unreachable} />

      {unreachable && (
        <p className="text-sm text-muted-foreground">
          The status service didn&apos;t answer, which usually means the API is down too. This page tries again every
          minute.
        </p>
      )}

      {active.length > 0 && (
        <section aria-labelledby="active" className="space-y-3">
          <h2 id="active" className="text-lg font-medium text-foreground">
            Current incidents
          </h2>
          {active.map((i) => (
            <IncidentCard key={i.id} incident={i} components={components} />
          ))}
        </section>
      )}

      {scheduled.length > 0 && (
        <section aria-labelledby="scheduled" className="space-y-3">
          <h2 id="scheduled" className="text-lg font-medium text-foreground">
            Scheduled maintenance
          </h2>
          {scheduled.map((i) => (
            <IncidentCard key={i.id} incident={i} components={components} />
          ))}
        </section>
      )}

      {components.length > 0 && (
        <section aria-labelledby="components">
          <h2 id="components" className="text-lg font-medium text-foreground">
            Systems
          </h2>
          <ul className="mt-3 divide-y divide-border border border-border">
            {components.map((c) => (
              <ComponentRow key={c.id} c={c} />
            ))}
          </ul>
          <p className="mt-2 text-xs text-muted-foreground">
            Checked every minute from Verdyx&apos;s servers. A day is green from 99.9%, amber from 99%,
            red below. Minutes with no check count as down.
          </p>
        </section>
      )}

      {data && (
        <section aria-labelledby="past" className="space-y-3">
          <h2 id="past" className="text-lg font-medium text-foreground">
            Past incidents
          </h2>
          {recent.length === 0 ? (
            <p className="text-sm text-muted-foreground">No incidents in the last 14 days.</p>
          ) : (
            recent.map((i) => <IncidentCard key={i.id} incident={i} components={components} />)
          )}
        </section>
      )}

      <p className="border-t border-border pt-6 text-sm text-muted-foreground">
        Enterprise customers are covered by the <a href="/sla" className="text-primary hover:underline">service level
        agreement</a>
        {data ? `: ${data.sla.target}% monthly uptime for the API and scanning` : ""}, measured by these checks.
      </p>
    </div>
  );
}

export default function Status() {
  const { data, isError } = useQuery<StatusData>({
    queryKey: [STATUS_QUERY],
    refetchInterval: REFRESH_MS,
    staleTime: REFRESH_MS / 2,
    retry: 1,
  });
  return (
    <div className="min-h-screen bg-background text-muted-foreground font-sans">
      <SEO
        title="Status"
        description="Whether Verdyx's API, scanning, sign-in and alerts are working now, 90 days of uptime, and incidents."
        url="https://verdyx.dev/status"
      />
      <Navigation />
      <main id="main-content" tabIndex={-1} className="mx-auto max-w-4xl px-4 pb-20 pt-12 sm:px-6 sm:pt-16">
        <h1 className="text-3xl font-medium tracking-[-0.03em] text-foreground sm:text-4xl">Status</h1>
        <p className="mt-2 text-sm">Is Verdyx working right now, and how has it been doing?</p>
        <div className="mt-8">
          <StatusView data={data} unreachable={isError && !data} />
        </div>
      </main>
      <Footer tag="status" />
    </div>
  );
}
