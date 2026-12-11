import Link from 'next/link';
import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';

export default function NotFoundPage() {
  return (
    <div className="flex min-h-screen items-center justify-center bg-ivory px-4 py-12 text-ink">
      <div className="w-full max-w-lg rounded-3xl border border-border bg-surface p-8 text-center shadow-emerald-lg">
        <div className="flex justify-center">
          <ShieldEmblem size="md" animated />
        </div>
        <p className="mt-5 font-mono text-xs font-bold uppercase tracking-[0.16em] text-jade">
          404 · Route Not Found
        </p>
        <h1 className="mt-1.5 text-2xl font-bold tracking-tight text-evergreen">
          MANTLE Security Workspace Route Missing
        </h1>
        <p className="mt-2 text-sm leading-relaxed text-muted">
          The requested page does not exist in this MANTLE console. Return to the
          Security Command Center to inspect runs, agent traces, or evidence chains.
        </p>
        <div className="mt-6 flex flex-wrap justify-center gap-3">
          <Link
            href="/"
            className="inline-flex items-center gap-2 rounded-xl bg-evergreen px-4 py-2.5 text-xs font-semibold text-surface transition hover:bg-forest"
          >
            <MantleIcon name="dashboard" size={15} className="text-mint" />
            <span>Back to Command Center</span>
          </Link>
          <Link
            href="/icons"
            className="inline-flex items-center gap-2 rounded-xl border border-border bg-ivory px-4 py-2.5 text-xs font-semibold text-evergreen transition hover:border-jade"
          >
            <MantleIcon name="shield" size={15} />
            <span>Doodle Icon Kit</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
