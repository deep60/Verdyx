import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage } from "@/lib/teams";
import {
  adminReportsPath,
  decisionBody,
  decisionMessage,
  decisionPath,
  evidencePath,
  exportPath,
  type AdminVerdictReport,
  type Decision,
  type EvidenceSource,
  type ReportStatus,
} from "@/lib/feedback";

const pct = (v: number | null) => (v == null ? "" : ` ${Math.round(v * 100)}%`);

/** One reported verdict, with what the owner needs to decide it. */
export function ReportRow({ report, onDecided }: { report: AdminVerdictReport; onDecided?: () => void }) {
  const { toast } = useToast();
  const [evidence, setEvidence] = useState<EvidenceSource[] | null>(null);

  const check = useMutation({
    mutationFn: async () => (await (await apiRequest("GET", evidencePath(report.id))).json()) as { sources: EvidenceSource[] },
    onSuccess: (r) => setEvidence(r.sources),
    onError: (err) => toast({ title: "Couldn't check", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });
  const decide = useMutation({
    mutationFn: async (d: "confirm" | "reject") =>
      (await (await apiRequest("POST", decisionPath(report.id), decisionBody(d))).json()) as Decision,
    onSuccess: (d) => {
      toast({ title: decisionMessage(d) });
      onDecided?.();
    },
    onError: (err) => toast({ title: "Couldn't save", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  return (
    <li className="space-y-2 py-4" data-testid={`verdict-report-${report.id}`}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <a href={`/analysis/${report.submissionId}`} className="break-all font-medium text-primary hover:underline">
          {report.scan.target}
        </a>
        <span className="text-xs text-muted-foreground">
          {new Date(report.createdAt).toLocaleString()} · {report.reporter ?? "deleted account"}
        </span>
      </div>
      <p className="text-sm">
        Verdyx said <strong>{report.scan.verdict ?? "unknown"}</strong>
        {pct(report.scan.confidence)}; the reporter says it should be <strong>{report.shouldBe}</strong>.
      </p>
      <blockquote className="border-l-2 border-border pl-3 text-sm text-muted-foreground">{report.reason}</blockquote>
      {report.engines.length > 0 && (
        <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
          {report.engines.map((e) => (
            <li key={e.name}>
              {e.name}: {e.verdict}
              {pct(e.confidence)}
            </li>
          ))}
        </ul>
      )}
      {report.preview && <p className="text-xs text-amber-600 dark:text-amber-400">{report.preview}</p>}
      {evidence && (
        <ul className="text-xs text-muted-foreground">
          {evidence.map((s) => (
            <li key={s.name}>
              {s.name}: {s.status}
              {s.detail ? ` (${s.detail})` : ""}
            </li>
          ))}
        </ul>
      )}
      {report.status === "open" && (
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => check.mutate()} disabled={check.isPending}>
            Check outside sources
          </Button>
          <Button size="sm" onClick={() => decide.mutate("confirm")} disabled={decide.isPending}>
            Confirm
          </Button>
          <Button size="sm" variant="outline" onClick={() => decide.mutate("reject")} disabled={decide.isPending}>
            Reject
          </Button>
        </div>
      )}
    </li>
  );
}

/** The site owner's queue of reported verdicts, and the training exports. */
export function AdminVerdictReports() {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<ReportStatus>("open");
  const key = [adminReportsPath(status)];
  const { data, isLoading, isError } = useQuery<{ reports: AdminVerdictReport[] }>({ queryKey: key });
  const reports = data?.reports ?? [];

  return (
    <Card className="glassmorphism" data-testid="admin-verdict-reports">
      <CardHeader>
        <CardTitle className="text-base">Reported verdicts</CardTitle>
        <CardDescription>
          People&apos;s reports of wrong verdicts. Confirming one saves a training example for the models, unless the
          scan&apos;s owner turned that off. Only you can decide.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <Select value={status} onValueChange={(v) => setStatus(v as ReportStatus)}>
            <SelectTrigger aria-label="Filter by status" className="w-40">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="open">Open</SelectItem>
              <SelectItem value="confirmed">Confirmed</SelectItem>
              <SelectItem value="rejected">Rejected</SelectItem>
            </SelectContent>
          </Select>
          <a className="text-sm text-primary hover:underline" href={exportPath("pe")} download>
            Export Windows program examples
          </a>
          <a className="text-sm text-primary hover:underline" href={exportPath("url")} download>
            Export link examples
          </a>
        </div>
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : isError ? (
          <p className="text-sm text-muted-foreground">The reports couldn&apos;t be loaded.</p>
        ) : reports.length === 0 ? (
          <p className="text-sm text-muted-foreground">No {status} reports.</p>
        ) : (
          <ul className="divide-y divide-border">
            {reports.map((r) => (
              <ReportRow key={r.id} report={r} onDecided={() => queryClient.invalidateQueries({ queryKey: key })} />
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}
