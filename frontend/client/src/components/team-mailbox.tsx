import { Link } from "wouter";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Mail, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage } from "@/lib/teams";
import { formatWhen } from "@/components/api-keys-manager";
import { replyText, reportStatus, whoCanReport, type TeamMailboxData, type Tone } from "@/lib/mailbox";

const DOCS = "https://github.com/deep60/Verdyx/blob/main/docs/integrations/phishing-mailbox.md";

const toneClass: Record<Tone, string> = {
  danger: "text-red-500",
  warning: "text-amber-500",
  ok: "text-emerald-500",
  muted: "text-muted-foreground",
};

/** The team's phishing mailbox. Every member sees it; owners and admins change it. */
export function TeamMailbox({ teamId, teamName, manager }: { teamId: string; teamName: string; manager: boolean }) {
  const base = `/api/orgs/${teamId}/mailbox`;
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { data, isLoading, isError } = useQuery<TeamMailboxData>({ queryKey: [base], refetchInterval: 30000 });
  const refresh = () => queryClient.invalidateQueries({ queryKey: [base] });
  const onError = (err: unknown) =>
    toast({ title: "Couldn't save", description: serverMessage(err, "Please try again."), variant: "destructive" });
  const change = useMutation({
    mutationFn: (body: { enabled?: boolean; replies?: boolean }) => apiRequest("PUT", base, body),
    onSuccess: refresh,
    onError,
  });
  const rotate = useMutation({
    mutationFn: () => apiRequest("POST", `${base}/rotate`),
    onSuccess: refresh,
    onError,
  });

  if (isLoading) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (isError || !data) return <p className="text-sm text-muted-foreground">The phishing mailbox isn&apos;t available.</p>;

  const copy = async (address: string) => {
    try {
      await navigator.clipboard.writeText(address);
      toast({ title: "Address copied" });
    } catch {
      toast({ title: "Couldn't copy", description: "Select the address and copy it.", variant: "destructive" });
    }
  };

  return (
    <div className="space-y-5" data-testid="team-mailbox">
      <p className="text-sm text-muted-foreground">
        Give your people one address to forward suspicious emails to. Each one is scanned and saved to {teamName}, so
        your alerts and SIEM get it too.{" "}
        <a href={DOCS} target="_blank" rel="noreferrer" className="text-primary hover:underline">
          Setup guide
        </a>
      </p>

      {!data.available && (
        <p className="text-sm text-amber-500">The phishing mailbox isn&apos;t set up on this server yet.</p>
      )}

      {manager ? (
        <div className="flex items-center justify-between gap-4">
          <label htmlFor="mailbox-enabled" className="text-sm font-medium">
            Take reports by email
          </label>
          <Switch
            id="mailbox-enabled"
            checked={data.enabled}
            disabled={change.isPending || (!data.available && !data.enabled)}
            onCheckedChange={(enabled) => change.mutate({ enabled })}
          />
        </div>
      ) : (
        !data.enabled && (
          <p className="text-sm text-muted-foreground">
            The phishing mailbox is off. An owner or admin can turn it on.
          </p>
        )
      )}

      {data.enabled && data.address && (
        <div className="space-y-3 rounded-md border border-border p-3">
          <div className="flex flex-wrap items-center gap-2">
            <Mail className="h-4 w-4 text-muted-foreground" />
            <span className="min-w-0 break-all font-mono text-sm" data-testid="mailbox-address">
              {data.address}
            </span>
            <Button size="sm" variant="outline" onClick={() => copy(data.address!)}>
              <Copy className="mr-1 h-3.5 w-3.5" /> Copy
            </Button>
            {manager && (
              <Button
                size="sm"
                variant="ghost"
                disabled={rotate.isPending}
                onClick={() => {
                  if (window.confirm("Make a new address? Mail to the old one will be refused from now on.")) {
                    rotate.mutate();
                  }
                }}
              >
                <RefreshCw className="mr-1 h-3.5 w-3.5" /> New address
              </Button>
            )}
          </div>
          <p className="text-xs text-muted-foreground">{whoCanReport(data.domains)}</p>
          <p className="text-xs text-muted-foreground">
            Ask people to forward <strong>as an attachment</strong>, so the original email is what gets checked.
          </p>
          {manager && (
            <div className="flex items-start justify-between gap-4">
              <div>
                <label htmlFor="mailbox-replies" className="text-sm">
                  Answer the reporter with the verdict
                </label>
                <p className="text-xs text-muted-foreground">
                  {data.canReply
                    ? "Only when their mail provider proves the address is theirs."
                    : "This server can't send email yet, so nobody gets an answer."}
                </p>
              </div>
              <Switch
                id="mailbox-replies"
                checked={data.replies}
                disabled={change.isPending}
                onCheckedChange={(replies) => change.mutate({ replies })}
              />
            </div>
          )}
        </div>
      )}

      {(data.enabled || data.reports.length > 0) && (
        <div className="space-y-2">
          <h3 className="text-sm font-medium">Recent reports</h3>
          {data.reports.length === 0 ? (
            <p className="text-xs text-muted-foreground">No emails reported yet.</p>
          ) : (
            <ul className="divide-y divide-border text-sm" data-testid="mailbox-reports">
              {data.reports.map((r) => {
                const status = reportStatus(r);
                const reply = replyText(r);
                return (
                  <li key={r.submissionId} className="flex items-start justify-between gap-3 py-2">
                    <div className="min-w-0">
                      <Link href={`/analysis/${r.submissionId}`} className="block truncate hover:underline">
                        {(r.name ?? "").replace(/\.eml$/i, "") || "Email"}
                      </Link>
                      <p className="truncate text-xs text-muted-foreground">
                        {r.reporter} · {formatWhen(r.receivedAt)}
                        {reply && ` · ${reply}`}
                      </p>
                    </div>
                    <span className={`shrink-0 text-xs ${toneClass[status.tone]}`}>{status.text}</span>
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
