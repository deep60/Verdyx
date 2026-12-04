import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Github, Loader2 } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage } from "@/lib/teams";
import { timeAgo } from "@/lib/live-hunts";
import { MIN_SEVERITY_LABELS, SEVERITIES, type Severity } from "@/lib/alerts";
import {
  TOKEN_HELP_URL,
  connectionSummary,
  githubUrl,
  parseRepo,
  type GithubResponse,
} from "@/lib/github";

/**
 * Findings as GitHub issues, per person or team. The token is write-only:
 * it's sent when connecting or replacing it, and never shown again.
 */
export function GithubIssuesCard({ scope }: { scope: string }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const key = [githubUrl(scope)];
  const { data } = useQuery<GithubResponse>({ queryKey: key });
  const [repo, setRepo] = useState<string | null>(null);
  const [secret, setSecret] = useState("");
  const [minSeverity, setMinSeverity] = useState<Severity | null>(null);
  const teamId = scope === "personal" ? null : scope;

  const done = (r: GithubResponse, title: string) => {
    queryClient.setQueryData(key, r);
    setRepo(null);
    setSecret("");
    setMinSeverity(null);
    toast({ title });
  };
  const failed = (err: unknown) =>
    toast({ title: "Couldn't save", description: serverMessage(err, "Please try again."), variant: "destructive" });

  const save = useMutation({
    mutationFn: async (body: Record<string, unknown>) =>
      (await apiRequest("PUT", "/api/integrations/github", { teamId, ...body })).json(),
    onSuccess: (r: GithubResponse) => done(r, "GitHub connection saved"),
    onError: failed,
  });
  const remove = useMutation({
    mutationFn: async () => (await apiRequest("DELETE", githubUrl(scope))).json(),
    onSuccess: (r: GithubResponse) => done(r, "GitHub disconnected"),
    onError: failed,
  });

  if (!data) return null;
  const c = data.connection;
  const edit = data.canEdit;
  const repoText = repo ?? c?.repo ?? "";
  const parsed = parseRepo(repoText);
  const severity = minSeverity ?? c?.minSeverity ?? "high";
  const repoChanged = !c || parsed !== c.repo;
  const needsSecret = !c;
  const changed = repoChanged || secret.trim() !== "" || severity !== c?.minSeverity;
  const canSave = edit && parsed !== null && (!needsSecret || secret.trim() !== "") && changed;
  const busy = save.isPending || remove.isPending;

  return (
    <div className="space-y-3 rounded-md border border-border/60 p-3 lg:col-span-2" data-testid="github-issues">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="flex items-center gap-1.5 text-sm font-medium">
            <Github className="h-4 w-4" /> GitHub issues
          </p>
          <p className="text-xs text-muted-foreground">
            Verdyx opens an issue for each unresolved finding at or above a severity, closes it when a retest
            confirms the fix, and reopens it if the problem comes back.
          </p>
        </div>
        {c && edit && (
          <Switch
            checked={c.enabled}
            disabled={busy}
            aria-label="Sync findings to GitHub"
            onCheckedChange={(v) => save.mutate({ enabled: v })}
          />
        )}
      </div>

      {c && (
        <p className="text-xs" data-testid="github-status">
          <a href={c.repoUrl} target="_blank" rel="noreferrer" className="font-mono underline">
            {c.repo}
          </a>{" "}
          · <span className={c.lastError ? "text-destructive" : "text-muted-foreground"}>{connectionSummary(c)}</span>
          {c.lastSyncAt && <span className="text-muted-foreground"> Synced {timeAgo(c.lastSyncAt)}.</span>}
        </p>
      )}

      {edit ? (
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]">
          <div className="space-y-1">
            <Label htmlFor={`gh-repo-${scope}`} className="text-xs">
              Repository
            </Label>
            <Input
              id={`gh-repo-${scope}`}
              className="h-8 font-mono text-xs"
              placeholder="owner/name"
              value={repoText}
              onChange={(e) => setRepo(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor={`gh-secret-${scope}`} className="text-xs">
              {c ? "Replace access token" : "Fine-grained access token"}
            </Label>
            <Input
              id={`gh-secret-${scope}`}
              type="password"
              autoComplete="off"
              className="h-8 font-mono text-xs"
              placeholder={c ? "Saved; leave empty to keep it" : "github_pat_…"}
              value={secret}
              onChange={(e) => setSecret(e.target.value)}
            />
          </div>
          <div className="space-y-1">
            <span className="text-xs">Open issues for</span>
            <Select value={severity} onValueChange={(v) => setMinSeverity(v as Severity)}>
              <SelectTrigger className="h-8 w-[170px] text-xs" aria-label="Minimum severity for issues">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {SEVERITIES.map((s) => (
                  <SelectItem key={s} value={s}>
                    {MIN_SEVERITY_LABELS[s]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <p className="text-[11px] text-muted-foreground sm:col-span-3">
            Create a{" "}
            <a href={TOKEN_HELP_URL} target="_blank" rel="noreferrer" className="underline">
              fine-grained token
            </a>{" "}
            for only this repository with <span className="font-medium">Issues: Read and write</span>. Verdyx needs
            nothing else, stores it encrypted and never shows it again.
            {repoText && !parsed && <span className="text-destructive"> The repository must be owner/name.</span>}
          </p>
          <div className="flex gap-2 sm:col-span-3">
            <Button
              size="sm"
              className="h-8"
              disabled={!canSave || busy}
              onClick={() =>
                save.mutate({
                  repo: parsed,
                  minSeverity: severity,
                  enabled: true,
                  ...(secret.trim() ? { token: secret.trim() } : {}),
                })
              }
            >
              {save.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}
              {c ? "Save" : "Connect"}
            </Button>
            {c && (
              <Button size="sm" variant="outline" className="h-8" disabled={busy} onClick={() => remove.mutate()}>
                Disconnect
              </Button>
            )}
          </div>
        </div>
      ) : (
        <p className="text-[11px] text-muted-foreground">
          {c ? "Only team owners and admins can change this." : "Not connected. Team owners and admins can connect it."}
        </p>
      )}
    </div>
  );
}
