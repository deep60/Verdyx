import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Flag } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Textarea } from "@/components/ui/textarea";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage } from "@/lib/teams";
import type { ScanAccessInput } from "@/lib/privacy";
import {
  REASON_MAX,
  canReport,
  fetchMyReport,
  myReportPath,
  reasonLength,
  reportBody,
  reportPath,
  reportStatusLabel,
  validReason,
  type ShouldBe,
  type VerdictReport,
} from "@/lib/feedback";

/**
 * "Report wrong verdict" on a scan page. Once reported, the button becomes
 * the report's status. Verdyx's owner reviews each report; a confirmed one
 * can teach the models.
 */
export function ReportVerdict({
  submissionId,
  scan,
  userId,
}: {
  submissionId: string;
  scan: ScanAccessInput;
  userId?: string;
}) {
  const allowed = canReport(scan, userId);
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [shouldBe, setShouldBe] = useState<ShouldBe | "">("");
  const [reason, setReason] = useState("");

  const key = [myReportPath(submissionId)];
  const { data: report } = useQuery<VerdictReport | null>({
    queryKey: key,
    queryFn: () => fetchMyReport(submissionId),
    enabled: allowed,
  });

  const send = useMutation({
    mutationFn: () => apiRequest("POST", reportPath(submissionId), reportBody(shouldBe as ShouldBe, reason)),
    onSuccess: () => {
      setOpen(false);
      queryClient.invalidateQueries({ queryKey: key });
      toast({ title: "Report sent", description: "Thanks. You'll get an email when it's been reviewed." });
    },
    onError: (err) => toast({ title: "Couldn't send the report", description: serverMessage(err, "Please try again."), variant: "destructive" }),
  });

  if (!allowed) return null;
  if (report) {
    return (
      <Badge variant="outline" data-testid="report-status">
        {reportStatusLabel(report.status)}
      </Badge>
    );
  }

  const ready = shouldBe !== "" && validReason(reason) && !send.isPending;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button variant="outline" size="sm" data-testid="button-report-verdict">
          <Flag className="mr-2 h-4 w-4" aria-hidden />
          Report wrong verdict
        </Button>
      </DialogTrigger>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Report wrong verdict</DialogTitle>
          <DialogDescription>
            Verdyx&apos;s team reviews every report. A confirmed report helps the models avoid the same mistake.
          </DialogDescription>
        </DialogHeader>
        <div className="space-y-4">
          <div className="space-y-2">
            <Label>Should be</Label>
            <RadioGroup value={shouldBe} onValueChange={(v) => setShouldBe(v as ShouldBe)} className="flex gap-6">
              <div className="flex items-center gap-2">
                <RadioGroupItem value="malicious" id="should-be-malicious" />
                <Label htmlFor="should-be-malicious">Malicious</Label>
              </div>
              <div className="flex items-center gap-2">
                <RadioGroupItem value="safe" id="should-be-safe" />
                <Label htmlFor="should-be-safe">Safe</Label>
              </div>
            </RadioGroup>
          </div>
          <div className="space-y-2">
            <Label htmlFor="report-reason">Why?</Label>
            <Textarea
              id="report-reason"
              value={reason}
              maxLength={REASON_MAX}
              onChange={(e) => setReason(e.target.value)}
              placeholder="For example: this is our own signed installer, downloaded from our website."
              data-testid="input-report-reason"
            />
            <p className="text-xs text-muted-foreground">
              {reasonLength(reason)} / {REASON_MAX} characters, at least 10
            </p>
          </div>
        </div>
        <DialogFooter>
          <Button onClick={() => send.mutate()} disabled={!ready} data-testid="button-send-report">
            {send.isPending ? "Sending…" : "Send report"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
