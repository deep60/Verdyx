import { isSsoRequired } from "@/lib/sso";

// Two-factor sign-in: what the login page, the profile card and the admin
// page share. The server checks everything; these decide what to show.

export const STATUS_KEY = ["/api/users/me/two-factor"];
export const TWO_FACTOR_REQUIRED = "two_factor_required";

export interface TwoFactorStatus {
  enabled: boolean;
  recoveryCodesLeft: number;
}

export interface TwoFactorSetup {
  secret: string;
  otpauthUrl: string;
  qrSvg: string;
}

/** A code from the app, or a one-time recovery code. */
export interface TwoFactorProof {
  twoFactorCode?: string;
  recoveryCode?: string;
}

/** The sign-in answer that means "password right, now the code". */
export function isTwoFactorRequired(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const code = (err as Error & { code?: unknown }).code;
  return err.message === TWO_FACTOR_REQUIRED || code === TWO_FACTOR_REQUIRED;
}

/** What the login form sends. */
export function loginBody(identifier: string, password: string, proof?: TwoFactorProof) {
  return {
    identifier: identifier.trim(),
    password,
    ...(proof?.twoFactorCode ? { twoFactorCode: proof.twoFactorCode } : {}),
    ...(proof?.recoveryCode ? { recoveryCode: proof.recoveryCode } : {}),
  };
}

/** The digits of a typed code, at most six. */
export function cleanCode(s: string): string {
  return s.replace(/\D/g, "").slice(0, 6);
}

/** One code per line, for Copy and Download. */
export function formatRecoveryCodes(codes: string[]): string {
  return codes.map((c) => `${c}\n`).join("");
}

/**
 * The server's QR code as an image source. Shown in an <img>, so nothing in
 * it can run; anything that isn't a plain SVG is dropped.
 */
export function qrImageSrc(svg: string): string {
  const s = svg.trim();
  if (!/^(<\?xml[^>]*>\s*)?<svg[\s>]/.test(s) || /<script/i.test(s)) return "";
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(s)}`;
}

export function codesLeftText(n: number): string {
  return n === 1 ? "1 recovery code left" : `${n} recovery codes left`;
}

export type LoginStep = "password" | "code";

/**
 * The password step moves to the code step when a code is needed; a wrong
 * code stays there. A team that requires SSO sends them back to the start.
 */
export function nextLoginStep(step: LoginStep, err: unknown): LoginStep {
  if (isTwoFactorRequired(err)) return "code";
  if (isSsoRequired(err)) return "password";
  return step;
}

/** What the login page says after a failed attempt. */
export function loginErrorText(step: LoginStep, err: unknown): string {
  const msg = err instanceof Error ? err.message : "";
  if (/too many/i.test(msg)) return msg;
  if (step === "code") return "That code didn't work. Check your app and try again.";
  return "Invalid credentials. Please try again.";
}

/** What the admin's reset form sends. */
export function resetBody(identifier: string) {
  return { identifier: identifier.trim() };
}
