import { triggerCommandPalette } from "@/components/command-palette";
import { VerdyxLogo } from "@/components/verdyx-logo";
import { TextRoll } from "@/components/motion/text-roll";
import { useHideOnScroll } from "@/hooks/use-hide-on-scroll";
import { useEffect, useState } from "react";
import { Link, useLocation } from "wouter";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTrigger } from "@/components/ui/sheet";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Avatar, AvatarFallback } from "@/components/ui/avatar";
import { Menu, User, Users, LogOut, Wallet, Search, ShieldCheck } from "lucide-react";
import { useAuth } from "@/contexts/auth-context";
import { BOUNTIES_ENABLED } from "@/lib/features";

const navItems = [
  { href: "/", label: "Overview" },
  { href: "/architecture", label: "Architecture" },
  { href: "/dashboard", label: "Dashboard" },
  ...(BOUNTIES_ENABLED ? [{ href: "/marketplace", label: "Marketplace" }] : []),
  { href: "/benchmark", label: "Benchmark" },
  { href: "/pricing", label: "Pricing" },
  { href: "/api", label: "API" },
];

export function Navigation() {
  const [location] = useLocation();
  const { user, isAuthenticated, logout, connectWallet } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const tucked = useHideOnScroll();
  const [hash, setHash] = useState(() =>
    typeof window === "undefined" ? "" : window.location.hash,
  );

  useEffect(() => {
    const sync = () => setHash(window.location.hash);
    window.addEventListener("hashchange", sync);
    window.addEventListener("pushState", sync);
    window.addEventListener("replaceState", sync);
    return () => {
      window.removeEventListener("hashchange", sync);
      window.removeEventListener("pushState", sync);
      window.removeEventListener("replaceState", sync);
    };
  }, [location]);

  const isCurrent = (href: string) => {
    if (href.startsWith("/#")) return location === "/" && hash === href.slice(1);
    if (href === "/") return location === "/" && hash === "";
    return location === href;
  };

  const userInitials =
    user?.username
      .split(" ")
      .map((n) => n[0])
      .join("")
      .toUpperCase() || "U";

  return (
    <>
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:bg-mark focus:px-3 focus:py-2 focus:text-[#141513]"
        data-testid="link-skip-to-content"
      >
        Skip to main content
      </a>

      <header className="mark-neon pointer-events-none sticky top-0 z-50 flex justify-center px-3 pt-3 sm:px-4">
        <nav
          aria-label="Main"
          data-tucked={tucked && !mobileOpen}
          className="pointer-events-auto flex transition-transform duration-300 ease-expo-out focus-within:!translate-y-0 data-[tucked=true]:-translate-y-[150%] h-11 w-full max-w-fit items-center justify-between gap-1 rounded-full bg-[#141513] py-1.5 pl-2 pr-1.5 text-[#F3F1EA] shadow-[0_8px_30px_rgba(0,0,0,0.35),0_0_0_1px_rgba(243,241,234,0.12)] sm:gap-2"
        >
          <Link
            href="/"
            data-testid="link-home"
            className="flex shrink-0 items-center gap-2.5 rounded-full py-1 pl-1 pr-2 outline-none transition-colors hover:bg-white/10 focus-visible:ring-2 focus-visible:ring-[#F0D83A]"
          >
            <VerdyxLogo size={28} look textClassName="text-[14px]" />
          </Link>

          <div className="hidden items-center xl:flex">
            {navItems.map((item) => {
              const isActive = isCurrent(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  data-testid={`link-${item.label.toLowerCase()}`}
                  aria-current={isActive ? "page" : undefined}
                  className={`group whitespace-nowrap rounded-full px-3 py-1.5 text-[13px] font-medium outline-none transition-colors duration-150 focus-visible:ring-2 focus-visible:ring-[#F0D83A] ${
                    isActive
                      ? "bg-white/10 text-[#F3F1EA]"
                      : "text-[#F3F1EA]/70 hover:bg-white/10 hover:text-[#F3F1EA]"
                  }`}
                >
                  <TextRoll>{item.label}</TextRoll>
                </Link>
              );
            })}
          </div>

          <div className="hidden items-center gap-2 md:flex">
            <button
              type="button"
              onClick={triggerCommandPalette}
              data-testid="button-command-palette"
              className="inline-flex h-8 items-center gap-2 rounded-full bg-white/10 px-3 text-xs text-[#F3F1EA]/80 outline-none transition-colors hover:bg-white/15 hover:text-[#F3F1EA] focus-visible:ring-2 focus-visible:ring-[#F0D83A]"
              title="Open Analyst Command Palette (⌘K / Ctrl+K)"
            >
              <Search className="h-3.5 w-3.5 text-[#F0D83A]" />
              <span className="hidden lg:inline">Search / Scan…</span>
              <kbd className="ml-1 rounded-full bg-[#141513] px-1.5 py-0.5 font-mono text-xs text-[#F3F1EA]/70">
                ⌘K
              </kbd>
            </button>
            {isAuthenticated && user ? (
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    variant="ghost"
                    className="relative h-8 w-8 text-[#F3F1EA] hover:bg-[#23251F] hover:text-[#F3F1EA]"
                    aria-label="Account menu"
                  >
                    <Avatar className="h-8 w-8">
                      <AvatarFallback className="bg-[#F3F1EA] text-xs font-medium text-[#141513]">
                        {userInitials}
                      </AvatarFallback>
                    </Avatar>
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-56">
                  <DropdownMenuLabel>
                    <div className="flex flex-col space-y-1">
                      <p className="text-sm font-medium">{user.username}</p>
                      <p className="truncate font-mono text-xs text-muted-foreground">
                        {user.email}
                      </p>
                    </div>
                  </DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem asChild>
                    <Link href="/profile" className="flex w-full cursor-pointer items-center">
                      <User className="mr-2 h-4 w-4" />
                      <span>Analyst Profile</span>
                    </Link>
                  </DropdownMenuItem>
                  <DropdownMenuItem asChild>
                    <Link href="/teams" className="flex w-full cursor-pointer items-center">
                      <Users className="mr-2 h-4 w-4" />
                      <span>Teams</span>
                    </Link>
                  </DropdownMenuItem>
                  {user.isAdmin && (
                    <DropdownMenuItem asChild>
                      <Link href="/admin" className="flex w-full cursor-pointer items-center" data-testid="link-admin">
                        <ShieldCheck className="mr-2 h-4 w-4" />
                        <span>Admin</span>
                      </Link>
                    </DropdownMenuItem>
                  )}
                  {BOUNTIES_ENABLED && !user.walletAddress && (
                    <DropdownMenuItem onClick={connectWallet}>
                      <Wallet className="mr-2 h-4 w-4" />
                      <span>Connect Web3 Wallet</span>
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={logout}>
                    <LogOut className="mr-2 h-4 w-4" />
                    <span>Sign Out</span>
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            ) : (
              <div className="flex items-center gap-2">
                <Link href="/login">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="rounded-full text-[#F3F1EA] hover:bg-white/10 hover:text-[#F3F1EA]"
                    data-testid="button-login"
                  >
                    Sign In
                  </Button>
                </Link>
                <Link href="/register">
                  <Button
                    size="sm"
                    variant="mark"
                    className="rounded-full"
                    data-testid="button-register"
                  >
                    Get Started
                  </Button>
                </Link>
              </div>
            )}
          </div>

          <div className="flex items-center xl:hidden">
            <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
              <SheetTrigger asChild>
                <Button
                  variant="ghost"
                  size="icon"
                  className="h-8 w-8 rounded-full text-[#F3F1EA] hover:bg-white/10 hover:text-[#F3F1EA]"
                  aria-label="Open menu"
                  data-testid="button-menu"
                >
                  <Menu className="h-5 w-5" />
                </Button>
              </SheetTrigger>
              <SheetContent className="mark-neon w-[85vw] border-[#32342C] bg-[#141513] text-[#F3F1EA] sm:w-80">
                <div className="mt-8 flex flex-col gap-1">
                  <div className="mb-4 flex items-center gap-2 border-b border-[#32342C] pb-4">
                    <VerdyxLogo size={32} textClassName="text-base" showSubtitle />
                  </div>
                  {navItems.map((item) => {
                    const active = isCurrent(item.href);
                    return (
                      <Link
                        key={item.href}
                        href={item.href}
                        onClick={() => setMobileOpen(false)}
                        data-testid={`mobile-link-${item.label.toLowerCase()}`}
                        className={`px-1 py-2.5 text-sm ${
                          active ? "underline decoration-mark decoration-2 underline-offset-4" : "text-[#F3F1EA]/75"
                        }`}
                      >
                        {item.label}
                      </Link>
                    );
                  })}
                  <div className="mt-4 space-y-2 border-t border-[#32342C] pt-4">
                    {isAuthenticated && user ? (
                      <>
                        <Link href="/profile" onClick={() => setMobileOpen(false)}>
                          <Button variant="outline" className="w-full justify-start border-[#32342C] text-[#F3F1EA]">
                            <User className="mr-2 h-4 w-4" />
                            Analyst Profile
                          </Button>
                        </Link>
                        <Link href="/teams" onClick={() => setMobileOpen(false)}>
                          <Button variant="outline" className="w-full justify-start border-[#32342C] text-[#F3F1EA]">
                            <Users className="mr-2 h-4 w-4" />
                            Teams
                          </Button>
                        </Link>
                        {user.isAdmin && (
                          <Link href="/admin" onClick={() => setMobileOpen(false)}>
                            <Button variant="outline" className="w-full justify-start border-[#32342C] text-[#F3F1EA]">
                              <ShieldCheck className="mr-2 h-4 w-4" />
                              Admin
                            </Button>
                          </Link>
                        )}
                        {BOUNTIES_ENABLED && !user.walletAddress && (
                          <Button
                            variant="outline"
                            className="w-full justify-start border-[#32342C] text-[#F3F1EA]"
                            onClick={() => {
                              connectWallet();
                              setMobileOpen(false);
                            }}
                          >
                            <Wallet className="mr-2 h-4 w-4" />
                            Connect Wallet
                          </Button>
                        )}
                        <Button
                          variant="destructive"
                          className="w-full justify-start"
                          onClick={() => {
                            logout();
                            setMobileOpen(false);
                          }}
                        >
                          <LogOut className="mr-2 h-4 w-4" />
                          Sign Out
                        </Button>
                      </>
                    ) : (
                      <>
                        <Link href="/login" onClick={() => setMobileOpen(false)}>
                          <Button
                            variant="outline"
                            className="w-full border-[#32342C] bg-transparent text-[#F3F1EA]"
                            data-testid="mobile-button-login"
                          >
                            Sign In
                          </Button>
                        </Link>
                        <Link href="/register" onClick={() => setMobileOpen(false)}>
                          <Button
                            className="w-full bg-[#F3F1EA] text-[#141513] hover:bg-[#F3F1EA]/90"
                            data-testid="mobile-button-register"
                          >
                            Get Started
                          </Button>
                        </Link>
                      </>
                    )}
                  </div>
                </div>
              </SheetContent>
            </Sheet>
          </div>
        </nav>
      </header>
    </>
  );
}
