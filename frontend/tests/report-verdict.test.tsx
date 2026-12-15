import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ReportVerdict } from "@/components/report-verdict";
import { NIL_ID } from "@/lib/privacy";
import { canReport, myReportPath, reportBody, reportStatusLabel, validReason } from "@/lib/feedback";

const me = "11111111-1111-1111-1111-111111111111";

const render = (node: React.ReactNode, data?: [unknown[], unknown]) => {
  const client = new QueryClient();
  if (data) client.setQueryData(data[0], data[1]);
  return renderToStaticMarkup(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
};

describe("reporting a wrong verdict", () => {
  it("needs a reason of 10 to 1,000 characters once trimmed", () => {
    expect(validReason("   short   ")).toBe(false);
    expect(validReason("0123456789")).toBe(true);
    expect(validReason("é".repeat(1000))).toBe(true);
    expect(validReason("x".repeat(1001))).toBe(false);
  });

  it("posts shouldBe and the trimmed reason", () => {
    expect(reportBody("safe", "  our own installer  ")).toEqual({ shouldBe: "safe", reason: "our own installer" });
  });

  it("is offered to signed-in people on scans made while signed in", () => {
    expect(canReport({ submitterId: me }, me)).toBe(true);
    expect(canReport({ submitterId: "someone" }, me)).toBe(true);
    expect(canReport({ submitterId: NIL_ID }, me)).toBe(false);
    expect(canReport({ submitterId: me }, undefined)).toBe(false);
  });

  it("names each status plainly", () => {
    expect(reportStatusLabel("open")).toBe("Report open");
    expect(reportStatusLabel("confirmed")).toBe("Report confirmed");
    expect(reportStatusLabel("rejected")).toBe("Report rejected");
  });

  it("shows the button before a report, and the status chip after", () => {
    const scan = { submitterId: me, submissionType: "file" };
    const before = render(<ReportVerdict submissionId="s1" scan={scan} userId={me} />, [[myReportPath("s1")], null]);
    expect(before).toContain("Report wrong verdict");
    const after = render(<ReportVerdict submissionId="s1" scan={scan} userId={me} />, [
      [myReportPath("s1")],
      { id: "r1", shouldBe: "safe", status: "confirmed", createdAt: "2026-12-15T00:00:00Z", decidedAt: null },
    ]);
    expect(after).toContain("Report confirmed");
    expect(after).not.toContain("Report wrong verdict");
  });

  it("is hidden on a guest scan", () => {
    const html = render(<ReportVerdict submissionId="s1" scan={{ submitterId: NIL_ID }} userId={me} />);
    expect(html).toBe("");
  });
});
