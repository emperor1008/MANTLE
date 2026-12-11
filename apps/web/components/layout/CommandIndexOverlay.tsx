import Link from 'next/link';
import React, { useEffect, useRef, useState } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import type { NavSection } from '@/lib/types';

export interface CommandIndexDestination {
  id: NavSection;
  indexNumber: string;
  codeTitle: string;
  label: string;
  description: string;
  iconName: MantleIconName;
}

interface CommandIndexOverlayProps {
  open: boolean;
  activeSection: NavSection;
  destinations: CommandIndexDestination[];
  apiHealthy: boolean | null;
  pendingApprovalsCount: number;
  onSelect: (section: NavSection) => void;
  onClose: () => void;
}

export const CommandIndexOverlay: React.FC<CommandIndexOverlayProps> = ({
  open,
  activeSection,
  destinations,
  apiHealthy,
  pendingApprovalsCount,
  onSelect,
  onClose,
}) => {
  const [focusedIdx, setFocusedIdx] = useState<number>(0);
  const dialogRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const activeIndex = Math.max(
      0,
      destinations.findIndex((d) => d.id === activeSection)
    );
    setFocusedIdx(activeIndex);
    dialogRef.current?.focus();
  }, [activeSection, destinations, open]);

  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setFocusedIdx((prev) => (prev + 1) % destinations.length);
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setFocusedIdx((prev) => (prev - 1 + destinations.length) % destinations.length);
      } else if (e.key === 'Enter' && destinations[focusedIdx]) {
        const target = e.target as HTMLElement | null;
        if (target && target !== dialogRef.current && target.closest('button, a')) {
          return;
        }
        e.preventDefault();
        onSelect(destinations[focusedIdx].id);
        onClose();
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [destinations, focusedIdx, onClose, onSelect, open]);

  if (!open) return null;

  return (
    <div
      ref={dialogRef}
      tabIndex={-1}
      role="dialog"
      aria-modal="true"
      aria-label="MANTLE Command Index Navigation"
      className="fixed inset-0 z-[70] flex bg-forest text-surface backdrop-blur-sm focus:outline-none"
    >
      {/* Main Index Directory Column */}
      <div className="flex min-w-0 flex-1 flex-col overflow-y-auto px-5 py-6 sm:px-10 sm:py-8">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-mint/20 pb-4">
          <div className="flex items-center gap-2.5">
            <span className="inline-block h-3 w-3 bg-mint" aria-hidden="true" />
            <span className="font-mono text-xs font-bold uppercase tracking-[0.18em] text-mint">
              MANTLE // COMMAND INDEX
            </span>
          </div>
          <div className="flex items-center gap-3 font-mono text-xs text-mint/80">
            <span>[{String(destinations.length).padStart(2, '0')}] ROUTES</span>
            <span className="hidden sm:inline">· ESC TO CLOSE</span>
          </div>
        </div>

        {/* Vertical Stack of Numbered Destinations */}
        <ul className="my-4 flex-1 divide-y divide-mint/15">
          {destinations.map((dest, idx) => {
            const isActive = activeSection === dest.id;
            const isFocused = focusedIdx === idx;
            const highlight = isActive || isFocused;
            return (
              <li key={dest.id}>
                <button
                  type="button"
                  onMouseEnter={() => setFocusedIdx(idx)}
                  onClick={() => {
                    onSelect(dest.id);
                    onClose();
                  }}
                  className={`group flex w-full items-center justify-between gap-4 px-3 py-3.5 text-left transition sm:px-5 ${
                    highlight
                      ? 'bg-mint text-forest'
                      : 'text-surface hover:bg-evergreen/80'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-4 sm:gap-6">
                    <span
                      className={`font-mono text-xs font-bold sm:text-sm ${
                        highlight ? 'text-forest' : 'text-jade'
                      }`}
                    >
                      {dest.indexNumber}
                    </span>
                    <span
                      className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border ${
                        highlight
                          ? 'border-forest/30 bg-forest text-mint'
                          : 'border-mint/20 bg-evergreen text-mint'
                      }`}
                    >
                      <MantleIcon name={dest.iconName} size={18} />
                    </span>
                    <div className="min-w-0">
                      <p className="font-display text-base font-extrabold uppercase tracking-tight sm:text-xl">
                        {dest.codeTitle}
                      </p>
                      <p
                        className={`truncate text-xs ${
                          highlight ? 'text-forest/85' : 'text-mint/70'
                        }`}
                      >
                        {dest.description}
                      </p>
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    {dest.id === 'approvals' && pendingApprovalsCount > 0 ? (
                      <span
                        className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-bold ${
                          highlight
                            ? 'bg-forest text-mint'
                            : 'bg-warning/20 text-warning'
                        }`}
                      >
                        {pendingApprovalsCount} PENDING
                      </span>
                    ) : null}
                    <span className="font-mono text-xs font-bold">
                      {isActive ? 'ACTIVE' : 'OPEN →'}
                    </span>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>

        {/* Footer Utility Strip */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-mint/20 pt-4 text-xs">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[11px] uppercase tracking-wider text-mint/70">
              UTILITIES:
            </span>
            <Link
              href="/icons"
              onClick={onClose}
              className="inline-flex items-center gap-1.5 rounded-lg border border-mint/30 bg-evergreen px-3 py-1.5 font-mono text-[11px] font-semibold text-mint hover:border-mint"
            >
              <MantleIcon name="shield" size={13} />
              <span>DOODLE ICON KIT ↗</span>
            </Link>
            <span className="rounded-lg border border-mint/20 bg-forest px-3 py-1.5 font-mono text-[11px] text-mint/85">
              SANDBOX: LOCAL DETERMINISTIC
            </span>
            <span className="rounded-lg border border-mint/20 bg-forest px-3 py-1.5 font-mono text-[11px] text-mint/85">
              API: {apiHealthy === true ? 'ONLINE' : apiHealthy === false ? 'OFFLINE' : 'CHECKING'}
            </span>
          </div>
          <span className="font-mono text-[11px] text-mint/60">
            ↑↓ NAVIGATE · ENTER SELECT
          </span>
        </div>
      </div>

      {/* Right Vertical Jade/Mint Accent Rail (GOABUILDS-inspired rail adapted to Emerald Intelligence) */}
      <div className="flex w-12 shrink-0 flex-col items-center justify-between border-l-2 border-forest bg-jade py-5 text-forest sm:w-16">
        <button
          type="button"
          onClick={onClose}
          aria-label="Close Command Index"
          className="flex h-9 w-9 items-center justify-center rounded-lg border-2 border-forest bg-ivory text-forest shadow-sm transition hover:bg-mint sm:h-10 sm:w-10"
        >
          <MantleIcon name="close" size={18} strokeWidth={2.2} />
        </button>

        <span
          className="whitespace-nowrap font-mono text-[10px] font-bold uppercase tracking-[0.22em] text-forest sm:text-xs"
          style={{ writingMode: 'vertical-rl', transform: 'rotate(180deg)' }}
        >
          MANTLE • AI SECURITY INTELLIGENCE GRID
        </span>

        <span className="font-mono text-[10px] font-bold text-forest">GRID</span>
      </div>
    </div>
  );
};
