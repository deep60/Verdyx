import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AdminTwoFactorReset, TwoFactorCard } from "@/components/two-factor-card";
import {
  STATUS_KEY,
  cleanCode,
  formatRecoveryCodes,
  isTwoFactorRequired,
  loginBody,
  loginErrorText,
  resetBody,
  nextLoginStep,
  qrImageSrc,
} from "@/lib/two-factor";

const render = (node: React.ReactNode, status?: unknown, teams?: unknown) => {
  const client = new QueryClient();
  if (teams) client.setQueryData(["/api/orgs"], teams);
  if (status) client.setQueryData(STATUS_KEY, status);
  return renderToStaticMarkup(<QueryClientProvider client={client}>{node}</QueryClientProvider>);
};

describe("two-factor sign-in", () => {
  it("says which teams require it", () => {
    const off = { data: { enabled: false, recoveryCodesLeft: 0 } };
    expect(render(<TwoFactorCard />, off, [{ name: "Blue", requireTwoFactor: true }, { name: "Red" }])).toContain("Blue requires two-factor");
    expect(render(<TwoFactorCard />, off, [{ name: "Red" }])).not.toContain("required-by-teams");
  });

  it("knows the sign-in needs a code only from that answer", () => {
    expect(isTwoFactorRequired(new Error("two_factor_required"))).toBe(true);
    expect(isTwoFactorRequired(Object.assign(new Error("x"), { code: "two_factor_required" }))).toBe(true);
    expect(isTwoFactorRequired(new Error("Invalid two-factor code"))).toBe(false);
    expect(isTwoFactorRequired(new Error("Invalid credentials"))).toBe(false);
    expect(isTwoFactorRequired("two_factor_required")).toBe(false);
  });

  it("keeps the digits of a typed code, at most six", () => {
    expect(cleanCode(" 12 34-56 7")).toBe("123456");
    expect(cleanCode("abc")).toBe("");
  });

  it("puts one recovery code per line for copying", () => {
    expect(formatRecoveryCodes(["ab3cd-ef4gh", "jk5mn-pq6rs"])).toBe("ab3cd-ef4gh\njk5mn-pq6rs\n");
  });

  it("sends a code or a recovery code with the password", () => {
    expect(loginBody(" ana ", "pw")).toEqual({ identifier: "ana", password: "pw" });
    expect(loginBody("ana", "pw", { twoFactorCode: "123456" })).toEqual({
      identifier: "ana",
      password: "pw",
      twoFactorCode: "123456",
    });
    expect(loginBody("ana", "pw", { recoveryCode: "ab3cd-ef4gh" })).toEqual({
      identifier: "ana",
      password: "pw",
      recoveryCode: "ab3cd-ef4gh",
    });
  });

  it("shows the QR code as an image, never as page markup", () => {
    const src = qrImageSrc('<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>');
    expect(src.startsWith("data:image/svg+xml;charset=utf-8,")).toBe(true);
    expect(src).not.toContain("<");
    expect(qrImageSrc("")).toBe("");
    expect(qrImageSrc("<script>alert(1)</script>")).toBe("");
  });
});

describe("the sign-in code step", () => {
  const required = new Error("two_factor_required");
  const wrong = new Error("Invalid two-factor code");
  it("moves to the code step only when a code is needed, and stays on it after a wrong code", () => {
    expect(nextLoginStep("password", required)).toBe("code");
    expect(nextLoginStep("code", wrong)).toBe("code");
    expect(nextLoginStep("password", new Error("Invalid credentials"))).toBe("password");
  });

  it("leaves the code step when the team requires single sign-on", () => {
    const sso = new Error("Acme SOC requires single sign-on. Sign in with SSO.");
    expect(nextLoginStep("code", sso)).toBe("password");
  });

  it("says what went wrong on each step", () => {
    expect(loginErrorText("code", wrong)).toBe("That code didn't work. Check your app and try again.");
    expect(loginErrorText("password", new Error("Invalid credentials"))).toBe("Invalid credentials. Please try again.");
    expect(loginErrorText("code", new Error("Too many failed attempts. Please try again in 15 minutes."))).toBe(
      "Too many failed attempts. Please try again in 15 minutes.",
    );
  });
});

describe("the two-factor card", () => {
  it("offers setup when it's off, with the Google and GitHub warning", () => {
    const html = render(<TwoFactorCard />, { success: true, data: { enabled: false, recoveryCodesLeft: 0 } });
    expect(html).toContain("Two-factor sign-in");
    expect(html).toContain("Set up");
    expect(html).toContain("Google or GitHub sign-in stops working while two-factor is on");
  });

  it("offers turning off and new codes when it's on", () => {
    const html = render(<TwoFactorCard />, { success: true, data: { enabled: true, recoveryCodesLeft: 9 } });
    expect(html).toContain("On");
    expect(html).toContain("9 recovery codes left");
    expect(html).toContain("Turn off");
    expect(html).toContain("New recovery codes");
    expect(html).not.toContain("Set up");
  });

  it("says one code when one is left", () => {
    const html = render(<TwoFactorCard />, { success: true, data: { enabled: true, recoveryCodesLeft: 1 } });
    expect(html).toContain("1 recovery code left");
  });
});

describe("the admin's two-factor reset", () => {
  it("asks for a username or email and says what happens", () => {
    const html = render(<AdminTwoFactorReset />);
    expect(html).toContain("Reset two-factor");
    expect(html).toContain("Username or email");
    expect(html).toContain("signed out and emailed");
  });

  it("sends the trimmed name", () => {
    expect(resetBody("  ana@example.com ")).toEqual({ identifier: "ana@example.com" });
  });
});
