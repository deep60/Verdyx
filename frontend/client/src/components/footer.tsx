import { VerdyxLogo } from "@/components/verdyx-logo";
import { Link } from "wouter";
import { ArrowUp } from "lucide-react";
import { Button } from "@/components/ui/button";
import { BOUNTIES_ENABLED } from "@/lib/features";

interface FooterProps {
  tag?: string;
}

const footerSections = [
  {
    title: "Platform",
    links: [
      { href: "/dashboard", label: "Analysis Dashboard" },
      ...(BOUNTIES_ENABLED ? [{ href: "/marketplace", label: "Bounty Marketplace" }] : []),
      { href: "/architecture", label: "Architecture & Pipeline" },
      { href: "/pricing", label: "Pricing" },
    ],
  },
  {
    title: "Capabilities",
    links: [
      { href: "/#capabilities", label: "File & URL Engines" },
      { href: "/architecture", label: "How Consensus Works" },
      { href: "/benchmark", label: "Detection Benchmark" },
      { href: "/#capabilities", label: "Security Engines" },
      { href: "/#capabilities", label: "Enterprise Use Cases" },
    ],
  },
  {
    title: "Developers",
    links: [
      { href: "/api", label: "REST & WebSocket API" },
      { href: "/api", label: "API Reference & Keys" },
      { href: "/login", label: "Analyst Sign In" },
      { href: "/register", label: "Create an Account" },
    ],
  },
];

export function Footer({ tag = "every engine · one verdict" }: FooterProps) {
  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: "smooth" });
  };

  return (
    <footer className="relative mt-auto border-t border-border bg-background">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-14 pb-10">
        <div className="grid gap-10 sm:grid-cols-2 lg:grid-cols-12 pb-12 border-b border-border">
          <div className="lg:col-span-5 space-y-4">
            <Link href="/" className="inline-flex items-center gap-2.5">
              <VerdyxLogo size={38} textClassName="text-xl" showSubtitle />
            </Link>

            <p className="text-sm text-muted-foreground max-w-sm leading-relaxed">
              Several engines on one file. Every vote, its confidence, and its evidence stay on the case.
            </p>

            <p className="inline-flex items-center gap-2 font-mono text-xs text-muted-foreground">
              <span className="h-1.5 w-1.5 rounded-full bg-mark" aria-hidden />
              {tag}
            </p>
          </div>

          {/* Navigation Columns (6 cols) */}
          <div className="sm:col-span-2 lg:col-span-6 grid grid-cols-2 sm:grid-cols-3 gap-8">
            {footerSections.map((section) => (
              <div key={section.title} className="space-y-3">
                <div className="text-xs font-mono uppercase tracking-widest text-foreground font-bold">
                  {section.title}
                </div>
                <ul className="space-y-1">
                  {section.links.map((link) => (
                    <li key={`${link.href}-${link.label}`}>
                      <Link
                        href={link.href}
                        className="text-sm text-muted-foreground hover:text-primary transition-colors inline-flex min-h-6 items-center gap-1 py-0.5 group"
                      >
                        <span className="group-hover:translate-x-0.5 transition-transform">
                          {link.label}
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </div>
            ))}
          </div>

          {/* Back to Top Column (1 col) */}
          <div className="lg:col-span-1 flex sm:justify-end items-start">
            <Button
              variant="outline"
              size="icon"
              onClick={scrollToTop}
              className="border-border"
              aria-label="Back to top"
            >
              <ArrowUp className="h-4 w-4" />
            </Button>
          </div>
        </div>

        <div className="pt-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-muted-foreground">
          <p className="font-mono">Every engine shown · thirty-six site checks · one verdict</p>
          <div className="flex flex-wrap items-center justify-center gap-4 font-mono">
            <Link href="/trust" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">Trust</Link>
            <Link href="/privacy" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">Privacy</Link>
            <Link href="/terms" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">Terms</Link>
            <Link href="/sla" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">SLA</Link>
            <Link href="/dpa" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">DPA</Link>
            <Link href="/status" className="inline-flex min-h-6 items-center px-1 hover:text-primary transition-colors">Status</Link>
            <span>© {new Date().getFullYear()} Verdyx</span>
          </div>
        </div>
      </div>
    </footer>
  );
}
