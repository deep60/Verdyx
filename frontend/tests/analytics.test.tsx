import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { PlatformAnalytics } from "@/components/platform-analytics";
import data from "@/data/benchmark.json";
import type { BenchmarkData } from "@/lib/benchmark";
import {
  activityUrl,
  browserTimezone,
  dayLabel,
  engineBenchmarkRows,
  flaggedShare,
  formatMs,
  hourLabel,
  type Activity,
  type ActivityTotals,
} from "@/lib/activity";

const totals: ActivityTotals = {
  scans: 30,
  today: 7,
  finished: 24,
  malicious: 9,
  suspicious: 3,
  benign: 11,
  unknown: 1,
  pending: 5,
  failed: 1,
};

const day = (date: string, extra: Partial<Activity["daily"][number]> = {}) => ({
  date,
  malicious: 0,
  suspicious: 0,
  benign: 0,
  unknown: 0,
  pending: 0,
  failed: 0,
  ...extra,
});

const activity: Activity = {
  scope: "mine",
  timezone: "Asia/Kolkata",
  totals,
  avgEngineMs: 2410,
  daily: [day("2026-11-27", { benign: 2 }), day("2026-11-28", { malicious: 2, suspicious: 1 })],
  hourly: [{ hour: "2026-11-28T13:00:00Z", scans: 3 }],
  kinds: [
    { kind: "file", count: 20 },
    { kind: "url", count: 9 },
    { kind: "email", count: 1 },
  ],
};

describe("analytics", () => {
  it("counts only finished scans in the flagged share", () => {
    expect(flaggedShare(totals)).toBe("50.0%");
    expect(flaggedShare({ ...totals, finished: 0 })).toBeNull();
  });

  it("labels days and hours for the viewer", () => {
    expect(dayLabel("2026-11-28")).toBe("28 Nov");
    expect(hourLabel("2026-11-28T13:00:00Z", "Asia/Kolkata")).toBe("18:30");
    expect(hourLabel("2026-11-28T13:00:00Z", "UTC")).toBe("13:00");
    expect(formatMs(2410)).toBe("2.4s");
    expect(formatMs(340)).toBe("340ms");
    expect(formatMs(null)).toBeNull();
  });

  it("builds the request from the scope and time zone", () => {
    expect(activityUrl("all", "Asia/Kolkata")).toBe("/api/analysis/activity?scope=all&tz=Asia%2FKolkata");
  });

  it("ranks engines by how much of the benchmark's malware they caught", () => {
    const rows = engineBenchmarkRows(data as BenchmarkData);
    expect(rows.length).toBeGreaterThan(3);
    for (let i = 1; i < rows.length; i++) expect(rows[i - 1].caughtPct).toBeGreaterThanOrEqual(rows[i].caughtPct);
    expect(rows.every((r) => !r.name.startsWith("Verdyx "))).toBe(true);
    const clam = rows.find((r) => r.name === "ClamAV");
    expect(clam?.samples).toBe((data as BenchmarkData).consensus.malware.total);
  });

  it("shows one scope, honest labels and the benchmark per engine", () => {
    const client = new QueryClient();
    client.setQueryData([activityUrl("mine", browserTimezone())], activity);
    client.setQueryData(
      ["/api/engines"],
      [
        { id: "1", name: "YARA Engine", status: "online" },
        { id: "2", name: "Windows Program Model (EMBER2024)", status: "advisory" },
      ],
    );
    const html = renderToStaticMarkup(
      <QueryClientProvider client={client}>
        <PlatformAnalytics />
      </QueryClientProvider>,
    );
    expect(html).toContain("your scans");
    expect(html).toContain("Flagged as threats");
    expect(html).not.toContain("Threat Detection Rate");
    expect(html).toContain("50.0%");
    expect(html).toContain("9 malicious, 3 suspicious of 24 finished");
    expect(html).toContain("7 today · 5 in progress · 1 failed");
    expect(html).toContain("of 2 · 1 advisory, not counted");
    expect(html).toContain("2.4s");
    expect(html).toContain("Verdicts by day");
    expect(html).toContain("Scans in the last 24 hours");
    expect(html).not.toContain("hasn&#x27;t been measured");
    expect(html).toContain("caught");
    expect(html).toContain("The full benchmark");
  });
});
