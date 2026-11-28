import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { Badge } from "@/components/ui/badge";
import { Checkbox } from "@/components/ui/checkbox";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { useToast } from "@/hooks/use-toast";
import { apiRequest } from "@/lib/queryClient";
import { serverMessage } from "@/lib/teams";
import {
  EMPTY_INCIDENT,
  IMPACT_LABEL,
  INCIDENT_STATUS_LABEL,
  STATUS_QUERY,
  affected,
  formatTime,
  incidentBody,
  type Impact,
  type Incident,
  type IncidentForm,
  type IncidentStatus,
} from "@/lib/status";

export const INCIDENTS_QUERY = "/api/admin/status/incidents";

interface AdminIncidents {
  incidents: Incident[];
  components: { id: string; name: string }[];
}

function useRefresh() {
  const qc = useQueryClient();
  return () => {
    qc.invalidateQueries({ queryKey: [INCIDENTS_QUERY] });
    qc.invalidateQueries({ queryKey: [STATUS_QUERY] });
  };
}

function NewIncident({ components }: { components: AdminIncidents["components"] }) {
  const [f, setF] = useState<IncidentForm>(EMPTY_INCIDENT);
  const { toast } = useToast();
  const refresh = useRefresh();
  const post = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiRequest("POST", INCIDENTS_QUERY, body),
    onSuccess: () => {
      toast({ title: "Posted on the status page" });
      setF(EMPTY_INCIDENT);
      refresh();
    },
    onError: (e) => toast({ title: serverMessage(e, "The incident couldn't be posted."), variant: "destructive" }),
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const r = incidentBody(f);
    if ("error" in r) {
      toast({ title: r.error, variant: "destructive" });
      return;
    }
    post.mutate(r.body);
  };
  const statuses: IncidentForm["status"][] =
    f.impact === "maintenance" ? ["scheduled", "investigating", "identified", "monitoring"] : ["investigating", "identified", "monitoring"];

  return (
    <form onSubmit={submit} className="space-y-4" data-testid="new-incident">
      <div className="space-y-1.5">
        <Label htmlFor="incident-title">Title</Label>
        <Input
          id="incident-title"
          value={f.title}
          maxLength={200}
          placeholder="Scans are taking longer than usual"
          onChange={(e) => setF({ ...f, title: e.target.value })}
        />
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label>Impact</Label>
          <Select
            value={f.impact}
            onValueChange={(v) => setF({ ...f, impact: v as Impact, status: v === "maintenance" ? f.status : f.status === "scheduled" ? "investigating" : f.status })}
          >
            <SelectTrigger aria-label="Impact">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {(Object.keys(IMPACT_LABEL) as Impact[]).map((i) => (
                <SelectItem key={i} value={i}>
                  {IMPACT_LABEL[i]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="space-y-1.5">
          <Label>Status</Label>
          <Select value={f.status} onValueChange={(v) => setF({ ...f, status: v as IncidentForm["status"] })}>
            <SelectTrigger aria-label="Status">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {statuses.map((s) => (
                <SelectItem key={s} value={s}>
                  {INCIDENT_STATUS_LABEL[s]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>
      {f.status === "scheduled" && (
        <div className="space-y-1.5">
          <Label htmlFor="incident-start">Starts (UTC)</Label>
          <Input
            id="incident-start"
            type="datetime-local"
            value={f.startsAt}
            onChange={(e) => setF({ ...f, startsAt: e.target.value })}
          />
        </div>
      )}
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Affected (none means all of Verdyx)</legend>
        <div className="grid gap-2 sm:grid-cols-2">
          {components.map((c) => (
            <label key={c.id} className="flex items-center gap-2 text-sm">
              <Checkbox
                checked={f.components.includes(c.id)}
                onCheckedChange={(on) =>
                  setF({
                    ...f,
                    components: on ? [...f.components, c.id] : f.components.filter((x) => x !== c.id),
                  })
                }
              />
              {c.name}
            </label>
          ))}
        </div>
      </fieldset>
      <div className="space-y-1.5">
        <Label htmlFor="incident-message">First update</Label>
        <Textarea
          id="incident-message"
          rows={3}
          value={f.message}
          placeholder="We're looking into slow scan results."
          onChange={(e) => setF({ ...f, message: e.target.value })}
        />
      </div>
      <Button type="submit" disabled={post.isPending}>
        {post.isPending ? "Posting…" : "Post on the status page"}
      </Button>
    </form>
  );
}

function PostUpdate({ incident }: { incident: Incident }) {
  const [status, setStatus] = useState<IncidentStatus>(incident.status === "scheduled" ? "investigating" : "resolved");
  const [message, setMessage] = useState("");
  const { toast } = useToast();
  const refresh = useRefresh();
  const post = useMutation({
    mutationFn: () => apiRequest("POST", `${INCIDENTS_QUERY}/${incident.id}/updates`, { status, message: message.trim() }),
    onSuccess: () => {
      toast({ title: status === "resolved" ? "Marked as resolved" : "Update posted" });
      setMessage("");
      refresh();
    },
    onError: (e) => toast({ title: serverMessage(e, "The update couldn't be posted."), variant: "destructive" }),
  });
  return (
    <form
      className="mt-3 flex flex-col gap-2 sm:flex-row sm:items-start"
      onSubmit={(e) => {
        e.preventDefault();
        if (!message.trim()) {
          toast({ title: "Write the update first.", variant: "destructive" });
          return;
        }
        post.mutate();
      }}
    >
      <Select value={status} onValueChange={(v) => setStatus(v as IncidentStatus)}>
        <SelectTrigger aria-label={`New status for ${incident.title}`} className="sm:w-40">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {(Object.keys(INCIDENT_STATUS_LABEL) as IncidentStatus[]).map((s) => (
            <SelectItem key={s} value={s}>
              {INCIDENT_STATUS_LABEL[s]}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <Input
        aria-label={`Update for ${incident.title}`}
        placeholder="What's changed"
        value={message}
        onChange={(e) => setMessage(e.target.value)}
        className="min-w-0 flex-1"
      />
      <Button type="submit" variant="outline" disabled={post.isPending}>
        Post update
      </Button>
    </form>
  );
}

/** The incident list, for administrators. */
export function IncidentList({ data }: { data: AdminIncidents }) {
  if (data.incidents.length === 0) {
    return <p className="text-sm text-muted-foreground">No incidents in the last 90 days.</p>;
  }
  return (
    <ul className="divide-y divide-border">
      {data.incidents.map((i) => (
        <li key={i.id} className="py-4">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">{i.title}</span>
            <Badge variant={i.status === "resolved" ? "outline" : "default"}>{INCIDENT_STATUS_LABEL[i.status]}</Badge>
            <span className="text-xs text-muted-foreground">
              {IMPACT_LABEL[i.impact]} · {affected(i.components, data.components)} · {formatTime(i.startsAt)}
            </span>
          </div>
          {i.updates[0] && <p className="mt-1 text-sm text-muted-foreground">{i.updates[0].message}</p>}
          <PostUpdate incident={i} />
        </li>
      ))}
    </ul>
  );
}

/** The admin console's status section: post incidents and update them. */
export function IncidentsAdmin() {
  const { data, isLoading, isError } = useQuery<AdminIncidents>({ queryKey: [INCIDENTS_QUERY] });
  return (
    <Card className="glassmorphism" data-testid="incidents-admin">
      <CardHeader>
        <CardTitle className="text-base">Status page</CardTitle>
        <CardDescription>
          Incidents and maintenance appear on <a href="/status" className="text-primary hover:underline">verdyx.dev/status</a>{" "}
          as soon as you post them. The page also shows the minute-by-minute checks on its own.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-8 lg:grid-cols-2">
        {isLoading ? (
          <p className="text-sm text-muted-foreground">Loading…</p>
        ) : isError || !data ? (
          <p className="text-sm text-muted-foreground">The incidents couldn&apos;t be loaded.</p>
        ) : (
          <>
            <div>
              <h3 className="mb-3 text-sm font-medium">Post an incident</h3>
              <NewIncident components={data.components} />
            </div>
            <div>
              <h3 className="mb-1 text-sm font-medium">Incidents</h3>
              <IncidentList data={data} />
            </div>
          </>
        )}
      </CardContent>
    </Card>
  );
}
