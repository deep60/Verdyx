import { VerdyxLogo } from "@/components/verdyx-logo";
import { useState } from "react";
import { Link, useLocation } from "wouter";
import { useAuth } from "@/contexts/auth-context";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from "@/components/ui/card";
import { Wallet, Mail, Lock, AlertCircle, Building2 } from "lucide-react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { SEO } from "@/components/seo";
import { LOGIN_META } from "@/lib/page-meta";
import { OAuthButtons } from "@/components/oauth-buttons";
import { BOUNTIES_ENABLED } from "@/lib/features";
import { oauthErrorFromUrl } from "@/lib/oauth-errors";
import { SsoSignIn } from "@/components/sso-sign-in";
import { isSsoRequired, ssoErrorFromUrl, ssoRequestedInUrl } from "@/lib/sso";
import { cleanCode, loginErrorText, nextLoginStep, type LoginStep } from "@/lib/two-factor";

export default function Login() {
  const [, setLocation] = useLocation();
  const { login, connectWallet } = useAuth();
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState(() => oauthErrorFromUrl() || ssoErrorFromUrl());
  const [ssoMode, setSsoMode] = useState(ssoRequestedInUrl);
  const [isLoading, setIsLoading] = useState(false);
  // After a right password on a two-factor account. The password stays in
  // memory only until the code is accepted or the person goes back.
  const [step, setStep] = useState<LoginStep>("password");
  const [code, setCode] = useState("");
  const [recoveryCode, setRecoveryCode] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);

  // Return the user to where they were headed before being redirected to login.
  const getRedirectTarget = () => {
    const params = new URLSearchParams(window.location.search);
    const redirect = params.get("redirect");
    return redirect ? decodeURIComponent(redirect) : "/dashboard";
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setIsLoading(true);

    try {
      const proof =
        step === "code"
          ? useRecovery
            ? { recoveryCode: recoveryCode.trim() }
            : { twoFactorCode: code }
          : undefined;
      await login(identifier, password, proof);
      setPassword("");
      setLocation(getRedirectTarget());
    } catch (err) {
      const next = nextLoginStep(step, err);
      if (isSsoRequired(err)) {
        setStep(next);
        setPassword("");
        // The team requires its identity provider: switch to that.
        setError((err as Error).message);
        setSsoMode(true);
      } else if (next !== step) {
        setStep(next);
      } else {
        setError(loginErrorText(step, err));
        setCode("");
      }
    } finally {
      setIsLoading(false);
    }
  };

  const backToPassword = () => {
    setStep("password");
    setPassword("");
    setCode("");
    setRecoveryCode("");
    setUseRecovery(false);
    setError("");
  };

  const handleWalletConnect = async () => {
    try {
      await connectWallet();
      setLocation(getRedirectTarget());
    } catch (_err) {
      setError("Failed to connect wallet. Please try again.");
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground flex items-center justify-center p-4 aurora-bg">
      <SEO noindex title={LOGIN_META.title} description={LOGIN_META.description} path={LOGIN_META.path} />

      <Card className="w-full max-w-md glassmorphism border-primary/20 relative z-10 animate-fade-up">
        <CardHeader className="space-y-1">
          <Link href="/" className="flex justify-center items-center gap-2.5 mb-4">
            <VerdyxLogo size={42} textClassName="text-xl text-foreground" showSubtitle />
          </Link>
          <CardTitle className="text-2xl text-center font-display tracking-tight">Welcome back</CardTitle>
          <CardDescription className="text-center">
            Sign in to your account to continue
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4">
          {error && (
            <Alert variant="destructive">
              <AlertCircle className="h-4 w-4" />
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          )}

          {step === "code" ? (
            <form onSubmit={handleSubmit} className="space-y-4" data-testid="two-factor-step">
              <p className="text-sm text-muted-foreground">
                {useRecovery
                  ? "Enter one of your recovery codes. Each one works once."
                  : "Enter the 6-digit code from your authenticator app."}
              </p>
              {useRecovery ? (
                <div className="space-y-2">
                  <Label htmlFor="recovery-code">Recovery code</Label>
                  <Input
                    id="recovery-code"
                    autoComplete="off"
                    placeholder="xxxxx-xxxxx"
                    value={recoveryCode}
                    onChange={(e) => setRecoveryCode(e.target.value)}
                    autoFocus
                    required
                    disabled={isLoading}
                  />
                </div>
              ) : (
                <div className="space-y-2">
                  <Label htmlFor="two-factor-code">Code</Label>
                  <Input
                    id="two-factor-code"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="123456"
                    value={code}
                    onChange={(e) => setCode(cleanCode(e.target.value))}
                    autoFocus
                    required
                    disabled={isLoading}
                  />
                </div>
              )}
              <Button
                type="submit"
                className="w-full glow-effect"
                disabled={isLoading || (useRecovery ? !recoveryCode.trim() : code.length !== 6)}
              >
                {isLoading ? "Checking..." : "Verify"}
              </Button>
              <div className="flex justify-between text-sm">
                <button
                  type="button"
                  className="text-primary hover:underline"
                  onClick={() => {
                    setUseRecovery(!useRecovery);
                    setError("");
                  }}
                >
                  {useRecovery ? "Use a code from your app instead" : "Use a recovery code instead"}
                </button>
                <button type="button" className="text-muted-foreground hover:underline" onClick={backToPassword}>
                  Back
                </button>
              </div>
            </form>
          ) : ssoMode ? (
            <>
              <SsoSignIn initialEmail={identifier.includes("@") ? identifier : ""} onError={setError} />
              <Button
                type="button"
                variant="ghost"
                className="w-full text-muted-foreground"
                onClick={() => {
                  setSsoMode(false);
                  setError("");
                }}
              >
                Sign in another way
              </Button>
            </>
          ) : (
            <>
              <form onSubmit={handleSubmit} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="identifier">Email or Username</Label>
                  <div className="relative">
                    <Mail className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                    <Input
                      id="identifier"
                      type="text"
                      placeholder="you@example.com or username"
                      value={identifier}
                      onChange={(e) => setIdentifier(e.target.value)}
                      className="pl-10"
                      required
                      disabled={isLoading}
                    />
                  </div>
                </div>

                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="password">Password</Label>
                    <a href="/forgot-password" className="text-sm text-primary hover:underline">
                      Forgot password?
                    </a>
                  </div>
                  <div className="relative">
                    <Lock className="absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
                    <PasswordInput
                      id="password"
                      placeholder="••••••••"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      className="pl-10"
                      required
                      disabled={isLoading}
                    />
                  </div>
                </div>

                <Button
                  type="submit"
                  className="w-full glow-effect"
                  disabled={isLoading}
                >
                  {isLoading ? "Signing in..." : "Sign in"}
                </Button>
              </form>

              <OAuthButtons />

              <Button
                type="button"
                variant="outline"
                className="w-full"
                onClick={() => {
                  setSsoMode(true);
                  setError("");
                }}
                data-testid="button-sso"
              >
                <Building2 className="mr-2 h-4 w-4" />
                Sign in with SSO
              </Button>
            </>
          )}

          {BOUNTIES_ENABLED && (
            <Button
              type="button"
              variant="ghost"
              className="w-full text-muted-foreground"
              onClick={handleWalletConnect}
            >
              <Wallet className="mr-2 h-4 w-4" />
              Use a wallet instead
            </Button>
          )}
        </CardContent>

        <CardFooter className="flex flex-col space-y-4">
          <div className="text-sm text-center text-muted-foreground">
            Don't have an account?{" "}
            <Link href="/register" className="text-primary hover:underline font-semibold">
              Sign up
            </Link>
          </div>

          <Link href="/" className="text-sm text-muted-foreground hover:text-primary transition-colors">
            ← Back to home
          </Link>
        </CardFooter>
      </Card>
    </div>
  );
}
