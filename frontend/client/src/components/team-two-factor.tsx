import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Lock, LogOut } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage, withoutTwoFactor, type TeamDetail, type TeamSummary } from "@/lib/teams";

const TEAMS = "/api/orgs";
const SHOWN = 10;

const nameOf = (m: { username?: string | null; email?: string | null }) => m.username ?? m.email ?? "Unknown user";

/** What turning the rule on does, and to whom. */
export function RequireDetails({ team }: { team: TeamDetail }) {
  const locked = withoutTwoFactor(team);
  return (
    <div className="space-y-2">
      <p>Members without two-factor are locked out of {team.name} right away, until they set it up.</p>
      {locked.length > 0 ? (
        <>
          <p>
            {locked.length === 1 ? "1 person doesn't" : `${locked.length} people don't`} have it yet:{" "}
            <span className="text-foreground">{locked.slice(0, SHOWN).map(nameOf).join(", ")}</span>
            {locked.length > SHOWN && ` and ${locked.length - SHOWN} more`}. We&apos;ll email them how.
          </p>
          <p>Anyone who signs in with the team&apos;s own single sign-on still gets in that way.</p>
        </>
      ) : (
        <p>Everyone in the team already has it.</p>
      )}
      <p>Team API keys keep working.</p>
    </div>
  );
}

/** Require two-factor sign-in for the team: for owners and admins. */
export function TeamTwoFactor({ team }: { team: TeamDetail }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [asking, setAsking] = useState(false);
  const required = team.requireTwoFactor ?? false;
  const save = useMutation({
    mutationFn: (on: boolean) => apiRequest("PUT", `${TEAMS}/${team.id}/two-factor`, { required: on }),
    onSuccess: (_r, on) => {
      queryClient.invalidateQueries({ queryKey: [TEAMS] });
      queryClient.invalidateQueries({ queryKey: [`${TEAMS}/${team.id}`] });
      toast({ title: on ? "Two-factor is now required" : "Two-factor is no longer required" });
    },
    onError: (e) =>
      toast({ title: "Couldn't save", description: serverMessage(e, "Please try again."), variant: "destructive" }),
  });
  const locked = withoutTwoFactor(team).length;
  return (
    <section className="space-y-3" data-testid="team-two-factor">
      <h3 className="text-sm font-medium">Two-factor sign-in</h3>
      <div className="flex items-start gap-3">
        <Switch
          id="team-require-2fa"
          checked={required}
          disabled={save.isPending}
          onCheckedChange={(on) => (on ? setAsking(true) : save.mutate(false))}
        />
        <div className="space-y-1">
          <Label htmlFor="team-require-2fa">Require two-factor sign-in</Label>
          <p className="text-xs text-muted-foreground">
            Members can open the team only if their account has two-factor on, or they signed in with the team&apos;s own
            single sign-on.
            {required &&
              (locked > 0
                ? ` ${locked === 1 ? "1 member doesn't" : `${locked} members don't`} have two-factor on; see Members.`
                : " Everyone has two-factor on.")}
          </p>
        </div>
      </div>
      <AlertDialog open={asking} onOpenChange={setAsking}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Require two-factor sign-in?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div>
                <RequireDetails team={team} />
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => save.mutate(true)}>Require it</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}

/** Shown in place of a team that requires two-factor, until it's set up. */
export function LockedTeam({ team, userId, onGone }: { team: TeamSummary; userId?: string; onGone: () => void }) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const leave = useMutation({
    mutationFn: () => apiRequest("DELETE", `${TEAMS}/${team.id}/members/${userId}`),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: [TEAMS] });
      onGone();
    },
    onError: (e) =>
      toast({ title: "Couldn't leave", description: serverMessage(e, "Please try again."), variant: "destructive" }),
  });
  const [leaving, setLeaving] = useState(false);
  return (
    <Card className="glassmorphism border-primary/20" data-testid="team-locked">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Lock className="h-5 w-5" aria-hidden /> {team.name} requires two-factor sign-in
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4 text-sm text-muted-foreground">
        <p>
          Set it up on your account to open the team. It takes a few minutes and an authenticator app. Your own scans
          aren&apos;t affected, but scans you saved to this team are locked too.
        </p>
        {team.sso && (
          <p>
            Or sign out, then choose <strong>Sign in with SSO</strong> to use your company&apos;s sign-in instead.
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button asChild>
            <a href="/profile#account">Set it up</a>
          </Button>
          {userId && (
            <Button variant="outline" onClick={() => setLeaving(true)} disabled={leave.isPending}>
              <LogOut className="mr-1 h-3.5 w-3.5" /> Leave team
            </Button>
          )}
        </div>
        <AlertDialog open={leaving} onOpenChange={setLeaving}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Leave {team.name}?</AlertDialogTitle>
              <AlertDialogDescription>
                You&apos;ll need a new invitation to come back. Scans you saved to it stay with the team.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={() => leave.mutate()}>Leave</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </CardContent>
    </Card>
  );
}
