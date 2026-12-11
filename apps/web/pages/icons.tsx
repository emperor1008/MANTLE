import Head from 'next/head';
import Link from 'next/link';
import React, { useMemo, useState } from 'react';
import {
  MANTLE_ICON_CATALOG,
  MantleIcon,
  type MantleIconSpec,
} from '@/components/icons/MantleIcon';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';

const CATEGORIES: Array<'All' | MantleIconSpec['category']> = [
  'All',
  'Core',
  'Agents',
  'Security',
  'Investigation',
  'Controls',
];

export default function IconPreviewPage() {
  const [query, setQuery] = useState('');
  const [category, setCategory] =
    useState<'All' | MantleIconSpec['category']>('All');
  const [size, setSize] = useState<number>(24);

  const visibleIcons = useMemo(() => {
    const q = query.trim().toLowerCase();
    return MANTLE_ICON_CATALOG.filter(
      (item) =>
        (category === 'All' || item.category === category) &&
        (!q ||
          item.name.toLowerCase().includes(q) ||
          item.label.toLowerCase().includes(q))
    );
  }, [category, query]);

  return (
    <>
      <Head>
        <title>MANTLE — Original Doodle Icon System</title>
      </Head>
      <div className="min-h-screen bg-ivory px-4 py-8 text-ink sm:px-8">
        <div className="mx-auto max-w-6xl space-y-6">
          <header className="flex flex-col justify-between gap-4 rounded-2xl border border-border bg-surface p-6 shadow-emerald sm:flex-row sm:items-center">
            <div className="flex items-center gap-4">
              <ShieldEmblem size="md" />
              <div>
                <p className="font-mono text-xs font-semibold uppercase tracking-widest text-jade">
                  MANTLE Design System · Hand-Drawn SVG Linework
                </p>
                <h1 className="mt-1 text-2xl font-bold tracking-tight text-evergreen">
                  Original Doodle Icon Family ({MANTLE_ICON_CATALOG.length} Icons)
                </h1>
              </div>
            </div>
            <Link
              href="/"
              className="inline-flex items-center gap-2 self-start rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface transition hover:bg-jade"
            >
              <MantleIcon name="chevron-left" size={16} />
              <span>Back to Command Center</span>
            </Link>
          </header>

          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-border bg-surface p-4 shadow-sm">
            <div className="relative min-w-[220px] flex-1">
              <MantleIcon
                name="search"
                size={16}
                className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-muted"
              />
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Filter doodle icons by name or label..."
                aria-label="Filter doodle icons"
                className="w-full rounded-xl border border-border bg-ivory py-2 pl-9 pr-3 text-xs text-ink focus:border-jade focus:bg-surface focus:outline-none"
              />
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {CATEGORIES.map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategory(cat)}
                  className={`rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition ${
                    category === cat
                      ? 'border-evergreen bg-evergreen text-surface'
                      : 'border-border bg-ivory text-evergreen hover:border-jade'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-1.5 font-mono text-xs">
              <span className="text-muted">Size:</span>
              {[16, 20, 24, 32].map((px) => (
                <button
                  key={px}
                  type="button"
                  onClick={() => setSize(px)}
                  className={`rounded-lg border px-2 py-1 ${
                    size === px
                      ? 'border-jade bg-[#E9F6EF] font-bold text-evergreen'
                      : 'border-border bg-ivory text-muted'
                  }`}
                >
                  {px}px
                </button>
              ))}
            </div>
          </div>

          {visibleIcons.length === 0 ? (
            <div className="rounded-2xl border border-dashed border-border bg-surface p-8 text-center text-xs text-muted">
              No doodle icons match your current filter. Clear search or select &quot;All&quot;.
            </div>
          ) : (
            <div className="grid gap-4 sm:grid-cols-2 md:grid-cols-3 lg:grid-cols-4">
              {visibleIcons.map((item) => (
                <div
                  key={item.name}
                  className="flex items-center gap-4 rounded-2xl border border-border bg-surface p-4 shadow-sm transition hover:border-jade"
                >
                  <div className="flex h-12 w-12 shrink-0 items-center justify-center rounded-xl border border-[#B8E3C6] bg-[#E9F6EF] text-evergreen">
                    <MantleIcon name={item.name} size={size} />
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-sm font-bold text-evergreen">
                      {item.label}
                    </p>
                    <p className="truncate font-mono text-[11px] text-jade">
                      {item.name}
                    </p>
                    <p className="text-[10px] uppercase tracking-wider text-muted">
                      {item.category}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </>
  );
}
