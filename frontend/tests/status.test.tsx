import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { StatusView } from "@/pages/status";
import { IncidentList } from "@/components/incidents-admin";
import { SLA_CREDITS, SLA_UPTIME, SlaContent } from "@/components/sla-content";
import {
  EMPTY_INCIDENT,
  affected,
  dayTone,
  formatDuration,
  formatUptime,
  incidentBody,
  type Incident,
  type StatusData,
} from "@/lib/status";

const days = (n: number, uptime: (i: number) => number | null) =>
  Array.from({ length: n }, (_, i) => ({
    date: new Date(Date.UTC(2026, 8, 1) + i * 86_400_000).toISOString().slice(0, 10),
    uptime: uptime(i),
  }));

const incident = (over: Partial<Incident> = {}): Incident => ({
  id: "i1",
  title: "Scans are slow",
  impact: "minor",
  status: "investigating",
  components: ["scanning"],
  startsAt: "2026-11-28T10:00:00Z",
  resolvedAt: null,
  updates: [{ status: "investigating", message: "We're looking into slow scan results.", at: "2026-11-28T10:05:00Z" }],
  ...over,
});

const data = (over: Partial<StatusData> = {}): StatusData => ({
  status: "operational",
  updatedAt: "2026-11-28T12:00:00Z",
  components: [
    {
      id: "api",
      name: "API",
      status: "operational",
      since: "2026-11-01T00:00:00Z",
      uptime90: 99.98,
      uptimeMonth: 100,
      days: days(90, (i) => (i < 60 ? null : i === 80 ? 99.5 : 100)),
    },
    {
      id: "scanning",
      name: "File and URL scanning",
      status: "operational",
      since: "2026-11-01T00:00:00Z",
      uptime90: 100,
      uptimeMonth: 100,
      days: days(90, () => 100),
    },
  ],
  incidents: { active: [], scheduled: [], recent: [] },
  sla: { target: 99.9 },
  ...over,
});

describe("status helpers", () => {
  it("colours days and formats uptime", () => {
    expect(dayTone(null)).toBe("muted");
    expect(dayTone(100)).toBe("ok");
    expect(dayTone(99.9)).toBe("ok");
    expect(dayTone(99.5)).toBe("warning");
    expect(dayTone(98)).toBe("danger");
    expect(formatUptime(100)).toBe("100%");
    expect(formatUptime(99.987)).toBe("99.99%");
    expect(formatUptime(null)).toBe("–");
    expect(formatDuration("2026-11-28T10:00:00Z", "2026-11-28T10:45:00Z")).toBe("45 min");
    expect(formatDuration("2026-11-28T10:00:00Z", "2026-11-28T12:15:00Z")).toBe("2 h 15 min");
    expect(formatDuration("2026-11-20T10:00:00Z", "2026-11-28T10:00:00Z")).toBe("8 days");
    const cs = [{ id: "api", name: "API" }, { id: "scanning", name: "File and URL scanning" }];
    expect(affected([], cs)).toBe("All of Verdyx");
    expect(affected(["scanning", "api"], cs)).toBe("File and URL scanning, API");
  });

  it("checks an incident before posting it", () => {
    const now = new Date("2026-11-28T12:00:00Z");
    const ok = incidentBody({ ...EMPTY_INCIDENT, title: " Slow scans ", message: " Looking. ", components: ["scanning"] }, now);
    expect(ok).toEqual({
      body: { title: "Slow scans", impact: "minor", status: "investigating", components: ["scanning"], message: "Looking." },
    });
    expect("error" in incidentBody({ ...EMPTY_INCIDENT, message: "x" }, now)).toBe(true);
    expect("error" in incidentBody({ ...EMPTY_INCIDENT, title: "x" }, now)).toBe(true);
    const maint = { ...EMPTY_INCIDENT, title: "Database upgrade", message: "Planned.", impact: "maintenance" as const, status: "scheduled" as const };
    expect("error" in incidentBody({ ...maint, startsAt: "" }, now)).toBe(true);
    expect("error" in incidentBody({ ...maint, startsAt: "2026-11-28T11:00" }, now)).toBe(true);
    expect("error" in incidentBody({ ...maint, impact: "minor", startsAt: "2026-11-29T02:00" }, now)).toBe(true);
    // datetime-local is read as UTC.
    expect(incidentBody({ ...maint, startsAt: "2026-11-29T02:00" }, now)).toMatchObject({
      body: { startsAt: "2026-11-29T02:00:00.000Z" },
    });
  });
});

describe("the status page", () => {
  it("shows the headline, each system's 90 days and uptime", () => {
    const html = renderToStaticMarkup(<StatusView data={data()} unreachable={false} />);
    expect(html).toContain("All systems operational");
    expect(html).toContain('data-testid="component-api"');
    expect(html).toContain("This month 100% · 90 days 99.98%");
    // One bar per day.
    const api = html.slice(html.indexOf('data-testid="component-api"'), html.indexOf('data-testid="component-scanning"'));
    expect(api.match(/<span title=/g)?.length).toBe(90);
    expect(api).toContain("no data");
    expect(api).toContain("99.50%");
    expect(html).toContain("No incidents in the last 14 days.");
    expect(html).toContain("99.9% monthly uptime");
  });

  it("shows incidents and maintenance", () => {
    const html = renderToStaticMarkup(
      <StatusView
        data={data({
          status: "degraded",
          incidents: {
            active: [incident()],
            scheduled: [incident({ id: "m1", title: "Database upgrade", impact: "maintenance", status: "scheduled", components: [], startsAt: "2026-11-29T02:00:00Z" })],
            recent: [incident({ id: "r1", title: "Sign-in errors", status: "resolved", resolvedAt: "2026-11-27T11:30:00Z", startsAt: "2026-11-27T10:00:00Z" })],
          },
        })}
        unreachable={false}
      />,
    );
    expect(html).toContain("Some systems are slow or partly unavailable");
    expect(html).toContain("Current incidents");
    expect(html).toContain("We&#x27;re looking into slow scan results.");
    expect(html).toContain("File and URL scanning · Started 28 Nov, 10:00 UTC");
    expect(html).toContain("Scheduled maintenance");
    expect(html).toContain("All of Verdyx · Starts 29 Nov, 02:00 UTC");
    expect(html).toContain("Lasted 1 h 30 min");
  });

  it("says so when the API doesn't answer", () => {
    const html = renderToStaticMarkup(<StatusView unreachable />);
    expect(html).toContain("We can&#x27;t reach Verdyx right now");
    expect(html).not.toContain("Past incidents");
  });
});

describe("the admin console's incidents", () => {
  it("lists incidents with a form to update each", () => {
    const client = new QueryClient();
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <IncidentList
          data={{
            incidents: [incident(), incident({ id: "r1", title: "Sign-in errors", status: "resolved" })],
            components: [{ id: "scanning", name: "File and URL scanning" }],
          }}
        />
      </QueryClientProvider>,
    );
    expect(html).toContain("Scans are slow");
    expect(html).toContain("Minor · File and URL scanning");
    expect(html).toContain('aria-label="Update for Scans are slow"');
    expect(html).toContain("Sign-in errors");
  });
});

describe("the SLA", () => {
  it("promises what the status page measures against", () => {
    const rust = readFileSync(resolve(__dirname, "../../backend/api-gateway/src/services/status.rs"), "utf8");
    expect(rust).toContain(`pub const SLA_TARGET: f64 = ${SLA_UPTIME};`);
    expect(SLA_CREDITS[0].below).toBe(SLA_UPTIME);
    const html = renderToStaticMarkup(<SlaContent />);
    expect(html).toContain("99.9%");
    expect(html).toContain("99.0% to below 99.9%");
    expect(html).toContain("Below 95.0%");
    expect(html).toContain("support@verdyx.dev");
    expect(html).toContain("1 hour, any time");
  });
});
