import Head from 'next/head';
import Link from 'next/link';
import React from 'react';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';

interface AuthLayoutProps {
  title: string;
  eyebrow: string;
  heading: string;
  subtitle: string;
  children: React.ReactNode;
  footer?: React.ReactNode;
}

export const AuthLayout: React.FC<AuthLayoutProps> = ({
  title,
  eyebrow,
  heading,
  subtitle,
  children,
  footer,
}) => {
  return (
    <div className="min-h-screen bg-[hsl(var(--hero-bg))] text-[hsl(var(--foreground))] selection:bg-[hsl(var(--primary))] selection:text-[hsl(var(--primary-foreground))]">
      <Head>
        <title>{title} — MANTLE</title>
      </Head>

      <div className="mx-auto flex min-h-screen max-w-6xl flex-col justify-between px-4 py-8 sm:px-6 lg:px-8">
        <header className="flex items-center justify-between">
          <Link
            href="/"
            className="inline-flex items-center gap-2.5 text-[hsl(var(--foreground))] transition hover:text-[hsl(var(--primary))]"
          >
            <ShieldEmblem size="sm" animated={false} />
            <span className="font-display text-base font-bold tracking-[0.2em]">
              MANTLE
            </span>
          </Link>
          <div className="flex items-center gap-4 text-xs text-[hsl(var(--muted-foreground))]">
            <Link href="/login" className="hover:text-[hsl(var(--foreground))]">
              Sign In
            </Link>
            <Link
              href="/signup"
              className="rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] px-3 py-1.5 font-semibold text-[hsl(var(--foreground))] transition hover:border-[hsl(var(--primary))]/60"
            >
              Create Account
            </Link>
          </div>
        </header>

        <main className="mx-auto my-10 w-full max-w-md">
          <div className="rounded-2xl border border-white/10 bg-[#141414]/95 p-7 shadow-[0_24px_60px_rgba(0,0,0,0.65)]">
            <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.22em] text-[hsl(var(--primary))]">
              {eyebrow}
            </p>
            <h1 className="mt-2 font-display text-2xl font-bold tracking-tight text-[hsl(var(--foreground))]">
              {heading}
            </h1>
            <p className="mt-1.5 text-sm leading-relaxed text-[hsl(var(--muted-foreground))]">
              {subtitle}
            </p>

            <div className="mt-6">{children}</div>
          </div>

          {footer ? (
            <div className="mt-5 text-center text-xs text-[hsl(var(--muted-foreground))]">
              {footer}
            </div>
          ) : null}
        </main>

        <footer className="flex items-center justify-between border-t border-white/10 pt-4 font-mono text-[11px] text-[hsl(var(--muted-foreground))]">
          <span>LOCAL-FIRST · POLICY-ENFORCED · EVIDENCE-BACKED</span>
          <span>CUSTOMER IDENTITY</span>
        </footer>
      </div>
    </div>
  );
};
