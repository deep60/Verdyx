import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Badge } from "@/components/ui/badge";
import { PasswordInput } from "@/components/ui/password-input";
import { apiRequest } from "@/lib/queryClient";
import { useToast } from "@/hooks/use-toast";
import { serverMessage, type TeamSummary } from "@/lib/teams";
import {
  STATUS_KEY,
  cleanCode,
  codesLeftText,
  formatRecoveryCodes,
  qrImageSrc,
  resetBody,
  type TwoFactorSetup,
  type TwoFactorStatus,
} from "@/lib/two-factor";

type Step = "idle" | "password" | "scan" | "codes" | "off" | "regen";

const BASE = "/api/users/me/two-factor";

async function post<T>(path: string, body: unknown): Promise<T> {
  const res = await apiRequest("POST", `${BASE}${path}`, body);
  const json = await res.json();
  return json.data as T;
}

/** Profile → Account: turn on authenticator-app codes, see recovery codes left, turn off. */
export function TwoFactorCard() {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { data } = useQuery<{ data?: TwoFactorStatus }>({ queryKey: STATUS_KEY });
  const status = data?.data;
  // Teams that lock this person out if it's turned off.
  const { data: teams = [] } = useQuery<TeamSummary[]>({ queryKey: ["/api/orgs"] });
  const requiring = teams.filter((t) => t.requireTwoFactor).map((t) => t.name);

  const [step, setStep] = useState<Step>("idle");
  const [password, setPassword] = useState("");
  const [setup, setSetup] = useState<TwoFactorSetup | null>(null);
  const [code, setCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [recovery, setRecovery] = useState("");
  const [codes, setCodes] = useState<string[]>([]);
  const [error, setError] = useState("");

  const reset = () => {
    setStep("idle");
    setPassword("");
    setSetup(null);
    setCode("");
    setRecovery("");
    setUseRecovery(false);
    setError("");
  };
  // Teams that require two-factor open or lock with it.
  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: STATUS_KEY });
    queryClient.invalidateQueries({ predicate: (q) => String(q.queryKey[0]).startsWith("/api/orgs") });
  };
  const fail = (err: unknown) => setError(serverMessage(err, "Please try again."));
  const proof = () => (useRecovery ? { recoveryCode: recovery.trim() } : { code });

  const start = useMutation({
    mutationFn: () => post<TwoFactorSetup>("/setup", { password }),
    onSuccess: (s) => {
      setPassword("");
      setSetup(s);
      setError("");
      setStep("scan");
    },
    onError: fail,
  });
  const enable = useMutation({
    mutationFn: () => post<{ recoveryCodes: string[] }>("/enable", { code }),
    onSuccess: (r) => {
      setCodes(r.recoveryCodes);
      setSetup(null);
      setCode("");
      setError("");
      setStep("codes");
      refresh();
    },
    onError: fail,
  });
  const turnOff = useMutation({
    mutationFn: () => post("/disable", proof()),
    onSuccess: () => {
      reset();
      refresh();
      toast({ title: "Two-factor sign-in is off" });
    },
    onError: fail,
  });
  const regen = useMutation({
    mutationFn: () => post<{ recoveryCodes: string[] }>("/recovery-codes", proof()),
    onSuccess: (r) => {
      setCodes(r.recoveryCodes);
      setCode("");
      setRecovery("");
      setUseRecovery(false);
      setError("");
      setStep("codes");
      refresh();
    },
    onError: fail,
  });

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(formatRecoveryCodes(codes));
      toast({ title: "Copied" });
    } catch {
      toast({ title: "Couldn't copy", description: "Select the codes and copy them.", variant: "destructive" });
    }
  };
  const download = () => {
    const url = URL.createObjectURL(new Blob([formatRecoveryCodes(codes)], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "verdyx-recovery-codes.txt";
    a.click();
    URL.revokeObjectURL(url);
  };

  const submit = (e: FormEvent, run: () => void) => {
    e.preventDefault();
    setError("");
    run();
  };

  const proofFields = (
    <>
      {useRecovery ? (
        <div className="space-y-2">
          <Label htmlFor="tf-recovery">Recovery code</Label>
          <Input
            id="tf-recovery"
            autoComplete="off"
            placeholder="xxxxx-xxxxx"
            value={recovery}
            onChange={(e) => setRecovery(e.target.value)}
          />
        </div>
      ) : (
        <div className="space-y-2">
          <Label htmlFor="tf-code">Code from your app</Label>
          <Input
            id="tf-code"
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="123456"
            value={code}
            onChange={(e) => setCode(cleanCode(e.target.value))}
          />
        </div>
      )}
      <button
        type="button"
        className="text-xs text-primary hover:underline"
        onClick={() => {
          setUseRecovery(!useRecovery);
          setError("");
        }}
      >
        {useRecovery ? "Use a code from your app instead" : "Use a recovery code instead"}
      </button>
    </>
  );

  const proofReady = useRecovery ? recovery.trim().length > 0 : code.length === 6;
  const qr = setup ? qrImageSrc(setup.qrSvg) : "";

  return (
    <Card className="glassmorphism border-primary/20" data-testid="two-factor-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="h-5 w-5 text-primary" aria-hidden />
          Two-factor sign-in
          {status?.enabled && <Badge variant="secondary">On</Badge>}
        </CardTitle>
        <CardDescription>
          Signing in with your password also asks for a code from an authenticator app, such as Google
          Authenticator, 1Password or Authy.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        {error && <p className="text-sm text-destructive">{error}</p>}

        {status && requiring.length > 0 && (step === "off" || !status.enabled) && (
          <p className="text-sm" data-testid="required-by-teams">
            {requiring.join(", ")} {requiring.length === 1 ? "requires" : "require"} two-factor sign-in.{" "}
            {step === "off" ? "Turning it off locks you out until you set it up again." : "Set it up to open the team."}
          </p>
        )}

        {step === "idle" && status && !status.enabled && (
          <>
            <p className="text-sm text-muted-foreground">
              Google or GitHub sign-in stops working while two-factor is on: you'll sign in with your password and
              a code. If you only ever used Google or GitHub, set a password first with "Forgot password?" on the
              sign-in page.
            </p>
            <Button onClick={() => setStep("password")}>Set up</Button>
          </>
        )}

        {step === "idle" && status?.enabled && (
          <>
            <p className="text-sm text-muted-foreground">{codesLeftText(status.recoveryCodesLeft)}</p>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => setStep("regen")}>
                New recovery codes
              </Button>
              <Button variant="destructive" onClick={() => setStep("off")}>
                Turn off
              </Button>
            </div>
          </>
        )}

        {step === "password" && (
          <form className="space-y-3" onSubmit={(e) => submit(e, () => start.mutate())}>
            <div className="space-y-2">
              <Label htmlFor="tf-password">Your password</Label>
              <PasswordInput
                id="tf-password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <div className="flex gap-2">
              <Button type="submit" disabled={!password || start.isPending}>
                Continue
              </Button>
              <Button type="button" variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </form>
        )}

        {step === "scan" && setup && (
          <form className="space-y-3" onSubmit={(e) => submit(e, () => enable.mutate())}>
            <p className="text-sm text-muted-foreground">Scan this with your authenticator app.</p>
            {qr && <img src={qr} alt="QR code for your authenticator app" className="h-48 w-48 rounded bg-white p-2" />}
            <p className="text-xs text-muted-foreground">
              Can't scan it? Enter this key in the app: <code className="break-all font-mono">{setup.secret}</code>{" "}
              or <a href={setup.otpauthUrl} className="text-primary hover:underline">open it in an app on this device</a>.
            </p>
            <div className="space-y-2">
              <Label htmlFor="tf-new-code">Code from your app</Label>
              <Input
                id="tf-new-code"
                inputMode="numeric"
                autoComplete="one-time-code"
                placeholder="123456"
                value={code}
                onChange={(e) => setCode(cleanCode(e.target.value))}
              />
            </div>
            <div className="flex gap-2">
              <Button type="submit" disabled={code.length !== 6 || enable.isPending}>
                Turn on
              </Button>
              <Button type="button" variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </form>
        )}

        {step === "codes" && (
          <div className="space-y-3">
            <p className="text-sm text-muted-foreground">
              Save these recovery codes somewhere safe. Each one signs you in once if you lose your phone. They
              won't be shown again.
            </p>
            <pre className="rounded border border-border bg-muted/40 p-3 font-mono text-sm" data-testid="recovery-codes">
              {formatRecoveryCodes(codes)}
            </pre>
            <div className="flex flex-wrap gap-2">
              <Button variant="outline" onClick={copy}>
                Copy
              </Button>
              <Button variant="outline" onClick={download}>
                Download
              </Button>
              <Button
                onClick={() => {
                  setCodes([]);
                  reset();
                }}
              >
                I've saved them
              </Button>
            </div>
          </div>
        )}

        {(step === "off" || step === "regen") && (
          <form
            className="space-y-3"
            onSubmit={(e) => submit(e, () => (step === "off" ? turnOff.mutate() : regen.mutate()))}
          >
            <p className="text-sm text-muted-foreground">
              {step === "off"
                ? "Enter a code to turn two-factor sign-in off."
                : "Enter a code to make new recovery codes. The old ones stop working."}
            </p>
            {proofFields}
            <div className="flex gap-2">
              <Button
                type="submit"
                variant={step === "off" ? "destructive" : "default"}
                disabled={!proofReady || turnOff.isPending || regen.isPending}
              >
                {step === "off" ? "Turn off" : "Make new codes"}
              </Button>
              <Button type="button" variant="ghost" onClick={reset}>
                Cancel
              </Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}

/** Admin page: turn someone's two-factor off after they lost their phone and their recovery codes. */
export function AdminTwoFactorReset() {
  const { toast } = useToast();
  const [identifier, setIdentifier] = useState("");
  const [confirming, setConfirming] = useState(false);

  const reset = useMutation({
    mutationFn: () => apiRequest("POST", "/api/admin/users/two-factor-reset", resetBody(identifier)),
    onSuccess: () => {
      toast({ title: "Two-factor sign-in reset", description: `${identifier.trim()} was signed out and emailed.` });
      setIdentifier("");
      setConfirming(false);
    },
    onError: (err) => {
      toast({ title: "Couldn't reset", description: serverMessage(err, "Please try again."), variant: "destructive" });
      setConfirming(false);
    },
  });

  return (
    <Card className="glassmorphism" data-testid="admin-two-factor-reset">
      <CardHeader>
        <CardTitle className="text-base">Reset two-factor</CardTitle>
        <CardDescription>
          For someone who lost their phone and their recovery codes. Check it's really them first. They're signed
          out and emailed, and can turn it on again from their profile.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (confirming) reset.mutate();
            else setConfirming(true);
          }}
        >
          <div className="space-y-2">
            <Label htmlFor="tf-reset-identifier">Username or email</Label>
            <Input
              id="tf-reset-identifier"
              value={identifier}
              onChange={(e) => {
                setIdentifier(e.target.value);
                setConfirming(false);
              }}
            />
          </div>
          <Button type="submit" variant={confirming ? "destructive" : "outline"} disabled={!identifier.trim() || reset.isPending}>
            {confirming ? `Yes, reset ${identifier.trim()}` : "Reset"}
          </Button>
          {confirming && (
            <Button type="button" variant="ghost" onClick={() => setConfirming(false)}>
              Cancel
            </Button>
          )}
        </form>
      </CardContent>
    </Card>
  );
}
