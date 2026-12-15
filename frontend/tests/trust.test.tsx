import { describe, expect, it } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { PrivacyContent } from "@/components/legal-content";
import { AT_A_GLANCE, RETENTION, TrustContent } from "@/components/trust-content";

const text = (html: string) => html.replace(/<[^>]+>/g, " ").replace(/&#x27;|&apos;/g, "'").replace(/\s+/g, " ");
const privacy = text(renderToStaticMarkup(<PrivacyContent />));
const trust = text(renderToStaticMarkup(<TrustContent />));

describe("trust page", () => {
  it("states the same retention periods as the privacy policy", () => {
    expect(privacy).toContain(`Uploaded files are deleted ${RETENTION.uploadedFiles} days after they are scanned`);
    expect(privacy).toContain(`Scans made while signed out are deleted after ${RETENTION.signedOutScans} days`);
    expect(privacy).toContain(`(${RETENTION.choices.slice(0, -1).join(", ")} or ${RETENTION.choices.at(-1)} days)`);
    expect(privacy).toContain(`backups are kept for ${RETENTION.backups} days`);
    expect(privacy).toContain(`activity log is kept for ${RETENTION.activityLogMonths} months`);
  });

  it("says the same thing about training as the privacy policy", () => {
    expect(privacy).toContain("Your account details are never used to train AI or machine-learning models");
    expect(privacy).toContain("Improving our models");
    expect(trust).toContain("never used to train models");
    expect(trust).toMatch(/unless you turn that off/);
  });

  it("states who can turn training off, which scans are never used, and what deleting removes", () => {
    expect(privacy).toContain("team owners and admins can turn it off for their team");
    expect(privacy).toContain("Scans made before this feature, and scans made while signed out, are never used");
    expect(privacy).toContain("(for team scans, when the team deletes the scan or the team)");
  });

  it("names the same storage providers as the privacy policy", () => {
    for (const p of ["Oracle Cloud (India)", "Cloudflare", "R2"]) expect(privacy).toContain(p);
    const where = AT_A_GLANCE.find(([q]) => q === "Where data is stored")![1];
    expect(where).toMatch(/Oracle Cloud \(India\).*Cloudflare R2/);
  });

  it("links to the policies it summarises", () => {
    for (const href of ["/privacy", "/sla", "/status", "/benchmark", "/.well-known/security.txt"]) {
      expect(renderToStaticMarkup(<TrustContent />)).toContain(`href="${href}"`);
    }
  });
});
