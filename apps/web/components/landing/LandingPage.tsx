import dynamic from 'next/dynamic';
import Head from 'next/head';
import Link from 'next/link';
import React, { useEffect, useState } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';
import Preloader from '@/components/Preloader';

const LazySplineHeroCanvas = dynamic(
  () =>
    import('@/components/landing/SplineHeroCanvas').then(
      (mod) => mod.SplineHeroCanvas
    ),
  {
    ssr: false,
    loading: () => (
      <div
        className="mantle-fallback-emerald pointer-events-none absolute inset-0 z-0"
        aria-hidden="true"
      />
    ),
  }
);

type LandingNavId = 'platform' | 'how-it-works' | 'security' | 'trust-layer';

const LANDING_NAV: Array<{ id: LandingNavId; label: string }> = [
  { id: 'platform', label: 'Platform' },
  { id: 'how-it-works', label: 'How It Works' },
  { id: 'security', label: 'Security' },
  { id: 'trust-layer', label: 'Trust Layer' },
];

const PLATFORM_PILLARS: Array<{
  num: string;
  icon: MantleIconName;
  title: string;
  body: string;
  meta: string;
}> = [
  {
    num: '01',
    icon: 'shield',
    title: 'MANTLE Policy Authority',
    body: 'Every agent and subagent tool invocation traverses ToolGateway, PolicyEngine, and strict TaskMandate capability checks before reaching an external tool.',
    meta: 'TOOLGATEWAY · POLICYENGINE',
  },
  {
    num: '02',
    icon: 'agent-network',
    title: 'TrueForge Lead & Subagent Core',
    body: 'Autonomous security investigations delegate bounded triage, MCP permission auditing, and remediation drafting across isolated subagent threads.',
    meta: 'TRUEFORGE 0.188.0 · LOOPBACK',
  },
  {
    num: '03',
    icon: 'approvals',
    title: 'Human Approval Pause & Resume',
    body: 'Sensitive operations pause deterministically on explicit literal tool names. Single-use argument-digest approvals cannot be replayed or tampered.',
    meta: 'SINGLE-USE APPROVAL GATE',
  },
];

const WORKFLOW_STEPS: Array<{
  step: string;
  title: string;
  detail: string;
}> = [
  {
    step: '01',
    title: 'Inspect Untrusted Inputs',
    detail:
      'Retrieve vendor documents and memory context strictly through mediated read tools tagged as untrusted evidence.',
  },
  {
    step: '02',
    title: 'Audit Scopes & Fixtures',
    detail:
      'Evaluate registered MCP tool manifests, TaskMandate bounds, and deterministic attack scenarios ATK-01 through ATK-07.',
  },
  {
    step: '03',
    title: 'Gate Sensitive Actions',
    detail:
      'Pause turns for explicit operator Allow or Deny decisions before persisting reports or executing state-mutating calls.',
  },
  {
    step: '04',
    title: 'Verify Independent State',
    detail:
      'Compare pre- and post-execution store digests against the SHA-256 tamper-evident audit chain after every run.',
  },
];

const SECURITY_CONTROLS: Array<{
  code: string;
  title: string;
  detail: string;
}> = [
  {
    code: 'GATE-01',
    title: 'Explicit Tool-Name Approval',
    detail:
      'Tools that declare non-destructive metadata hints still require explicit human approval when listed in MANTLE sensitive tool policy.',
  },
  {
    code: 'GATE-02',
    title: 'Zero Raw MCP Exposure',
    detail:
      'Agent runtimes connect exclusively to MANTLE Streamable-HTTP mediation endpoints using scoped per-investigation bearer tokens.',
  },
  {
    code: 'GATE-03',
    title: 'Fail-Closed Host & Sandbox Posture',
    detail:
      'Host shell execution remains disabled. Local Windows environments transparently report TrueForge sandbox execution as unavailable and fail closed.',
  },
];

const TRUST_CAPABILITIES: Array<{
  tag: string;
  title: string;
  detail: string;
}> = [
  {
    tag: 'ED25519',
    title: 'Delegated Agent Credentials',
    detail:
      'Cryptographically signed agent identities scope allowed MCP servers, tools, policy versions, and TTL expiration windows.',
  },
  {
    tag: 'CHAIN 31337',
    title: 'On-Chain Revocation Verification',
    detail:
      'ToolGateway queries local EVM MantleTrustRegistry status and blocks revoked or expired agent credentials before execution.',
  },
  {
    tag: 'SHA-256',
    title: 'Verifiable Evidence Bundles',
    detail:
      'Every investigation produces a canonical audit chain and deterministic digest ready for independent forensic verification.',
  },
];

export const LandingPage: React.FC = () => {
  const [activeNav, setActiveNav] = useState<LandingNavId>('platform');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Preloader - automatically unmounts when ready
  useEffect(() => {
    const handleLoad = () => {
      document.body.classList.remove('overflow-hidden');
    };

    if (document.readyState === 'complete') {
      handleLoad();
    } else {
      window.addEventListener('load', handleLoad);
      return () => window.removeEventListener('load', handleLoad);
    }
  }, []);

  useEffect(() => {
    if (typeof window === 'undefined' || !('IntersectionObserver' in window)) {
      return;
    }
    const elements = LANDING_NAV.map((item) => document.getElementById(item.id)).filter(
      (el): el is HTMLElement => el !== null
    );
    if (elements.length === 0) return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.find((entry) => entry.isIntersecting);
        if (visible?.target?.id) {
          setActiveNav(visible.target.id as LandingNavId);
        }
      },
      { rootMargin: '-35% 0px -50% 0px', threshold: 0.05 }
    );
    elements.forEach((el) => observer.observe(el));
    return () => observer.disconnect();
  }, []);

  return (
    <div className="min-h-screen bg-[hsl(var(--hero-bg))] text-[hsl(var(--foreground))] selection:bg-[hsl(var(--primary))] selection:text-[hsl(var(--primary-foreground))]">
      <Preloader />
      <Head>
        <title>MANTLE — Trust Every Action. Verify Every Outcome.</title>
        <meta
          name="description"
          content="Security intelligence for the autonomous AI era. Investigate agent threats, control sensitive actions, and verify execution through independent evidence."
        />
      </Head>

      {/* Transparent Floating Horizontal Navbar */}
      <header className="fixed inset-x-0 top-4 z-40 px-4 sm:px-6 lg:px-10">
        <div className="mx-auto max-w-7xl rounded-2xl border border-white/10 bg-[#141414]/80 px-4 py-3 shadow-[0_14px_40px_rgba(0,0,0,0.45)] backdrop-blur-md">
          <div className="flex items-center justify-between gap-4">
            {/* Left: MANTLE wordmark */}
            <Link
              href="/"
              className="group inline-flex shrink-0 items-center gap-2.5 focus:outline-none"
            >
              <ShieldEmblem size="sm" animated={false} />
              <span className="font-display text-base font-bold tracking-[0.2em] text-[hsl(var(--foreground))] transition-colors group-hover:text-[hsl(var(--primary))]">
                MANTLE
              </span>
            </Link>

            {/* Center: Section links */}
            <nav
              aria-label="Landing navigation"
              className="hidden items-center gap-7 md:flex"
            >
              {LANDING_NAV.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  data-active={activeNav === item.id}
                  onClick={() => setActiveNav(item.id)}
                  className="mantle-nav-link text-sm font-medium text-[hsl(var(--muted-foreground))] transition-colors hover:text-[hsl(var(--foreground))] data-[active=true]:text-[hsl(var(--foreground))]"
                >
                  {item.label}
                </a>
              ))}
            </nav>

            {/* Right: Open Console CTA + mobile trigger */}
            <div className="flex items-center gap-2.5">
              <Link
                href="/console"
                className="mantle-btn-press inline-flex items-center gap-2 rounded-lg bg-[hsl(var(--primary))] px-4 py-2 text-xs font-semibold tracking-wide text-[hsl(var(--primary-foreground))] shadow-[0_0_24px_-6px_hsla(119,99%,46%,0.55)] hover:brightness-110"
              >
                <span>Open Console</span>
                <MantleIcon name="chevron-right" size={14} strokeWidth={2.2} />
              </Link>

              <button
                type="button"
                aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
                aria-expanded={mobileMenuOpen}
                onClick={() => setMobileMenuOpen((prev) => !prev)}
                className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] text-[hsl(var(--foreground))] transition hover:border-[hsl(var(--primary))]/50 md:hidden"
              >
                <MantleIcon name={mobileMenuOpen ? 'close' : 'navigation'} size={16} />
              </button>
            </div>
          </div>

          {/* Mobile simplified dropdown nav */}
          {mobileMenuOpen ? (
            <nav
              aria-label="Mobile landing navigation"
              className="mt-3 flex flex-col gap-1 border-t border-white/10 pt-3 md:hidden"
            >
              {LANDING_NAV.map((item) => (
                <a
                  key={item.id}
                  href={`#${item.id}`}
                  onClick={() => {
                    setActiveNav(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className="rounded-lg px-3 py-2 text-sm font-medium text-[hsl(var(--foreground))] transition hover:bg-white/5 hover:text-[hsl(var(--primary))]"
                >
                  {item.label}
                </a>
              ))}
            </nav>
          ) : null}
        </div>
      </header>

      {/* Full-Screen Cinematic Hero */}
      <main>
        <section className="relative flex min-h-[100svh] w-full flex-col justify-end overflow-hidden border-b border-[hsl(var(--border))] px-5 pb-12 pt-28 sm:px-8 sm:pb-16 lg:px-14 lg:pb-20">
          <LazySplineHeroCanvas />

          <div className="relative z-20 mx-auto w-full max-w-7xl">
            <div className="max-w-3xl space-y-5">
              <p
                className="mantle-hero-stagger font-mono text-xs font-semibold uppercase tracking-[0.26em] text-[hsl(var(--primary))]"
                style={{ animationDelay: '40ms' }}
              >
                AI AGENT SECURITY OPERATIONS
              </p>

              <h1
                className="mantle-hero-stagger font-display font-bold leading-[1.03] tracking-tight text-[hsl(var(--foreground))]"
                style={{
                  fontSize: 'clamp(2.25rem, 5.4vw, 4.75rem)',
                  animationDelay: '120ms',
                }}
              >
                <span className="block">TRUST EVERY ACTION.</span>
                <span className="mt-1 block text-[hsl(var(--primary))]">
                  VERIFY EVERY OUTCOME.
                </span>
              </h1>

              <p
                className="mantle-hero-stagger text-base font-medium text-[hsl(var(--foreground))]/90 sm:text-xl"
                style={{ animationDelay: '200ms' }}
              >
                Security intelligence for the autonomous AI era.
              </p>

              <p
                className="mantle-hero-stagger max-w-xl text-sm leading-relaxed text-[hsl(var(--muted-foreground))] sm:text-base"
                style={{ animationDelay: '270ms' }}
              >
                Investigate agent threats. Control sensitive actions. Verify execution
                through independent evidence.
              </p>

              <div
                className="mantle-hero-stagger flex flex-wrap items-center gap-3.5 pt-2"
                style={{ animationDelay: '340ms' }}
              >
                <a
                  href="#platform"
                  className="mantle-btn-press inline-flex items-center gap-2 rounded-lg bg-[hsl(var(--primary))] px-5 py-3 text-sm font-semibold text-[hsl(var(--primary-foreground))] shadow-[0_12px_32px_-12px_hsla(119,99%,46%,0.65)] hover:brightness-110"
                >
                  <span>Explore MANTLE</span>
                  <MantleIcon name="chevron-right" size={16} strokeWidth={2.2} />
                </a>
                <Link
                  href="/console"
                  className="mantle-btn-press inline-flex items-center gap-2 rounded-lg border border-white/15 bg-[hsl(var(--nav-button))]/90 px-5 py-3 text-sm font-semibold text-[hsl(var(--foreground))] hover:border-[hsl(var(--primary))]/60 hover:bg-[#2E2E2E]"
                >
                  <span>Open Console</span>
                </Link>
              </div>

              <p
                className="mantle-hero-stagger pt-3 font-mono text-[11px] font-medium tracking-[0.2em] text-[hsl(var(--muted-foreground))]"
                style={{ animationDelay: '410ms' }}
              >
                LOCAL-FIRST · POLICY-ENFORCED · EVIDENCE-BACKED
              </p>
            </div>
          </div>
        </section>

        {/* 01 · PLATFORM */}
        <section
          id="platform"
          className="scroll-mt-24 border-b border-[hsl(var(--border))] bg-[hsl(var(--background))] px-5 py-20 sm:px-8 lg:px-14"
        >
          <div className="mx-auto max-w-7xl space-y-10">
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
              <div className="flex items-start gap-4">
                <span className="mt-1 shrink-0 rounded-md border border-[hsl(var(--primary))]/35 bg-[hsl(var(--hero-bg))] px-2.5 py-1 font-mono text-xs font-semibold text-[hsl(var(--primary))]">
                  01
                </span>
                <div>
                  <p className="font-mono text-xs uppercase tracking-[0.2em] text-[hsl(var(--muted-foreground))]">
                    PLATFORM ARCHITECTURE
                  </p>
                  <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[hsl(var(--foreground))] sm:text-3xl">
                    Built Around Independent Enforcement
                  </h2>
                </div>
              </div>
              <Link
                href="/console"
                className="inline-flex items-center gap-1.5 text-sm font-medium text-[hsl(var(--primary))] hover:underline"
              >
                <span>Launch Command Center</span>
                <MantleIcon name="chevron-right" size={14} />
              </Link>
            </div>

            <div className="grid gap-5 md:grid-cols-3">
              {PLATFORM_PILLARS.map((item) => (
                <article
                  key={item.num}
                  className="mantle-cinematic-card flex flex-col justify-between rounded-xl p-6"
                >
                  <div className="space-y-4">
                    <div className="flex items-center justify-between gap-3">
                      <span className="flex h-10 w-10 items-center justify-center rounded-lg border border-white/10 bg-[hsl(var(--hero-bg))] text-[hsl(var(--primary))]">
                        <MantleIcon name={item.icon} size={19} />
                      </span>
                      <span className="font-mono text-xs font-semibold text-[hsl(var(--muted-foreground))]">
                        {item.num}
                      </span>
                    </div>
                    <h3 className="font-display text-lg font-semibold text-[hsl(var(--foreground))]">
                      {item.title}
                    </h3>
                    <p className="text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
                      {item.body}
                    </p>
                  </div>
                  <p className="mt-6 border-t border-white/10 pt-3 font-mono text-[11px] tracking-[0.14em] text-[hsl(var(--primary))]/85">
                    {item.meta}
                  </p>
                </article>
              ))}
            </div>
          </div>
        </section>

        {/* 02 · HOW IT WORKS */}
        <section
          id="how-it-works"
          className="scroll-mt-24 border-b border-[hsl(var(--border))] bg-[hsl(var(--hero-bg))] px-5 py-20 sm:px-8 lg:px-14"
        >
          <div className="mx-auto max-w-7xl space-y-10">
            <div className="flex items-start gap-4">
              <span className="mt-1 shrink-0 rounded-md border border-[hsl(var(--primary))]/35 bg-[hsl(var(--background))] px-2.5 py-1 font-mono text-xs font-semibold text-[hsl(var(--primary))]">
                02
              </span>
              <div>
                <p className="font-mono text-xs uppercase tracking-[0.2em] text-[hsl(var(--muted-foreground))]">
                  OPERATIONAL WORKFLOW
                </p>
                <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[hsl(var(--foreground))] sm:text-3xl">
                  Deterministic Oversight From Triage to Proof
                </h2>
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              {WORKFLOW_STEPS.map((w) => (
                <div
                  key={w.step}
                  className="mantle-cinematic-card flex flex-col gap-3 rounded-xl p-5"
                >
                  <div className="flex items-center gap-3">
                    <span className="shrink-0 font-mono text-xs font-bold text-[hsl(var(--primary))]">
                      STEP {w.step}
                    </span>
                    <span className="h-px flex-1 bg-white/10" aria-hidden="true" />
                  </div>
                  <h3 className="font-display text-base font-semibold text-[hsl(var(--foreground))]">
                    {w.title}
                  </h3>
                  <p className="text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
                    {w.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 03 · SECURITY */}
        <section
          id="security"
          className="scroll-mt-24 border-b border-[hsl(var(--border))] bg-[hsl(var(--background))] px-5 py-20 sm:px-8 lg:px-14"
        >
          <div className="mx-auto max-w-7xl space-y-10">
            <div className="flex items-start gap-4">
              <span className="mt-1 shrink-0 rounded-md border border-[hsl(var(--primary))]/35 bg-[hsl(var(--hero-bg))] px-2.5 py-1 font-mono text-xs font-semibold text-[hsl(var(--primary))]">
                03
              </span>
              <div>
                <p className="font-mono text-xs uppercase tracking-[0.2em] text-[hsl(var(--muted-foreground))]">
                  POLICY &amp; APPROVAL BOUNDARIES
                </p>
                <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[hsl(var(--foreground))] sm:text-3xl">
                  Built to Fail Closed Without Exceptions
                </h2>
              </div>
            </div>

            <div className="grid gap-5 lg:grid-cols-3">
              {SECURITY_CONTROLS.map((ctrl) => (
                <div
                  key={ctrl.code}
                  className="mantle-cinematic-card rounded-xl p-6"
                >
                  <p className="font-mono text-xs font-semibold tracking-[0.16em] text-[hsl(var(--primary))]">
                    {ctrl.code}
                  </p>
                  <h3 className="mt-2 font-display text-lg font-semibold text-[hsl(var(--foreground))]">
                    {ctrl.title}
                  </h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
                    {ctrl.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 04 · TRUST LAYER */}
        <section
          id="trust-layer"
          className="scroll-mt-24 bg-[hsl(var(--hero-bg))] px-5 py-20 sm:px-8 lg:px-14"
        >
          <div className="mx-auto max-w-7xl space-y-10">
            <div className="flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
              <div className="flex items-start gap-4">
                <span className="mt-1 shrink-0 rounded-md border border-[hsl(var(--primary))]/35 bg-[hsl(var(--background))] px-2.5 py-1 font-mono text-xs font-semibold text-[hsl(var(--primary))]">
                  04
                </span>
                <div>
                  <p className="font-mono text-xs uppercase tracking-[0.2em] text-[hsl(var(--muted-foreground))]">
                    CRYPTOGRAPHIC &amp; EVM ATTESTATION
                  </p>
                  <h2 className="mt-1 font-display text-2xl font-bold tracking-tight text-[hsl(var(--foreground))] sm:text-3xl">
                    Verifiable Agent Identity &amp; Evidence
                  </h2>
                </div>
              </div>
              <Link
                href="/console"
                className="mantle-btn-press inline-flex items-center justify-center gap-2 rounded-lg bg-[hsl(var(--primary))] px-5 py-2.5 text-sm font-semibold text-[hsl(var(--primary-foreground))] hover:brightness-110"
              >
                <span>Open MANTLE Console</span>
                <MantleIcon name="chevron-right" size={15} />
              </Link>
            </div>

            <div className="grid gap-5 md:grid-cols-3">
              {TRUST_CAPABILITIES.map((cap) => (
                <div
                  key={cap.tag}
                  className="mantle-cinematic-card rounded-xl p-6"
                >
                  <span className="inline-block rounded border border-[hsl(var(--primary))]/30 bg-[hsl(var(--hero-bg))] px-2 py-0.5 font-mono text-[11px] font-semibold text-[hsl(var(--primary))]">
                    {cap.tag}
                  </span>
                  <h3 className="mt-3 font-display text-lg font-semibold text-[hsl(var(--foreground))]">
                    {cap.title}
                  </h3>
                  <p className="mt-2 text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
                    {cap.detail}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      <footer className="border-t border-[hsl(var(--border))] bg-[hsl(var(--background))] px-5 py-8 sm:px-8 lg:px-14">
        <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-4 sm:flex-row sm:items-center">
          <div className="flex items-center gap-3">
            <ShieldEmblem size="sm" animated={false} />
            <span className="font-display text-sm font-bold tracking-[0.18em] text-[hsl(var(--foreground))]">
              MANTLE
            </span>
            <span className="text-xs text-[hsl(var(--muted-foreground))]">
              Autonomous AI Agent Security Verification
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-5 text-xs text-[hsl(var(--muted-foreground))]">
            <span>LOCAL-FIRST · POLICY-ENFORCED · EVIDENCE-BACKED</span>
            <Link
              href="/console"
              className="font-semibold text-[hsl(var(--primary))] hover:underline"
            >
              Console →
            </Link>
          </div>
        </div>
      </footer>
    </div>
  );
};
