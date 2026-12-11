import Link from 'next/link';
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import {
  CommandIndexOverlay,
  type CommandIndexDestination,
} from '@/components/layout/CommandIndexOverlay';
import { IconButton } from '@/components/ui/DesignSystem';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';
import type { NavSection, UserRecord } from '@/lib/types';

export interface NotificationItem {
  id: string;
  title: string;
  detail: string;
  tone: 'success' | 'warning' | 'danger';
  runId?: string;
}

interface AppShellProps {
  activeSection: NavSection;
  onNavigate: (section: NavSection) => void;
  apiHealthy: boolean | null;
  searchQuery: string;
  onSearchChange: (value: string) => void;
  notifications: NotificationItem[];
  onSelectRun?: (runId: string) => void;
  currentUser?: UserRecord | null;
  authRequired?: boolean;
  pendingApprovalsCount?: number;
  onLogout?: () => void;
  children: React.ReactNode;
}

interface NavItemConfig {
  id: NavSection;
  indexNumber: string;
  codeTitle: string;
  label: string;
  description: string;
  iconName: MantleIconName;
  primaryTop?: boolean;
}

const ALL_NAV_ITEMS: NavItemConfig[] = [
  {
    id: 'overview',
    indexNumber: '01',
    codeTitle: 'COMMAND CENTER',
    label: 'Overview',
    description: 'Intelligence core, live telemetry, metrics, and security operations.',
    iconName: 'dashboard',
    primaryTop: true,
  },
  {
    id: 'researcher',
    indexNumber: '02',
    codeTitle: 'INVESTIGATIONS',
    label: 'Investigations',
    description: 'Autonomous TrueForge & AI Researcher investigations with human approval gates.',
    iconName: 'research',
    primaryTop: true,
  },
  {
    id: 'network',
    indexNumber: '03',
    codeTitle: 'AGENT NETWORK',
    label: 'Agent Network',
    description: 'Interactive topology across Manager, Research, Finance & ToolGateway.',
    iconName: 'agent-network',
    primaryTop: true,
  },
  {
    id: 'attack-lab',
    indexNumber: '04',
    codeTitle: 'ATTACK LAB',
    label: 'Attack Lab',
    description: 'Run deterministic scenarios ATK-01 through ATK-07 across agent boundaries.',
    iconName: 'attack',
    primaryTop: true,
  },
  {
    id: 'findings',
    indexNumber: '05',
    codeTitle: 'SECURITY FINDINGS',
    label: 'Findings',
    description: 'Severity filtering, denial analysis, and remediation drawer.',
    iconName: 'findings',
    primaryTop: true,
  },
  {
    id: 'approvals',
    indexNumber: '06',
    codeTitle: 'APPROVALS INBOX',
    label: 'Approvals',
    description: 'Separated single-use human approval review queue.',
    iconName: 'approvals',
    primaryTop: true,
  },
  {
    id: 'evidence',
    indexNumber: '07',
    codeTitle: 'EVIDENCE VAULT',
    label: 'Evidence',
    description: 'SHA-256 hash-chain integrity, forensic event inspector, and export.',
    iconName: 'evidence',
    primaryTop: true,
  },
  {
    id: 'targets',
    indexNumber: '08',
    codeTitle: 'TRUST LAYER',
    label: 'Trust Layer',
    description: 'Pinned MCP target manifest, policy scopes, and trust verification.',
    iconName: 'targets',
    primaryTop: true,
  },
  {
    id: 'assessments',
    indexNumber: '09',
    codeTitle: 'ASSESSMENTS',
    label: 'Assessments',
    description: 'Scoped evaluation projects, compatibility matrices, and reports.',
    iconName: 'assessments',
  },
  {
    id: 'history',
    indexNumber: '10',
    codeTitle: 'EXECUTION HISTORY',
    label: 'History',
    description: 'Recorded runs, replay comparisons, and execution checkpoint timelines.',
    iconName: 'history',
  },
  {
    id: 'regressions',
    indexNumber: '11',
    codeTitle: 'REGRESSION LAB',
    label: 'Regressions',
    description: 'Pinned deterministic baselines and automated security reruns.',
    iconName: 'regression',
  },
  {
    id: 'admin',
    indexNumber: '12',
    codeTitle: 'ADMIN & AUDIT',
    label: 'Admin & Audit',
    description: 'RBAC operators, retention policy, and attributed audit logs.',
    iconName: 'admin',
  },
  {
    id: 'settings',
    indexNumber: '13',
    codeTitle: 'SETTINGS',
    label: 'Settings',
    description: 'Runtime diagnostics, operational readiness, and icon kit.',
    iconName: 'settings',
  },
];

export const AppShell: React.FC<AppShellProps> = ({
  activeSection,
  onNavigate,
  apiHealthy,
  searchQuery,
  onSearchChange,
  notifications,
  onSelectRun,
  currentUser,
  authRequired = false,
  pendingApprovalsCount = 0,
  onLogout,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);
  const [moreOpen, setMoreOpen] = useState(false);
  const [notifOpen, setNotifOpen] = useState(false);
  const [indexOpen, setIndexOpen] = useState(false);
  const [scrollPct, setScrollPct] = useState(0);
  const notifContainerRef = useRef<HTMLDivElement | null>(null);
  const moreContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (typeof window === 'undefined') return;
    const onScroll = () => {
      const doc = document.documentElement;
      const max = Math.max(1, doc.scrollHeight - window.innerHeight);
      setScrollPct(Math.min(100, Math.max(0, Math.round((window.scrollY / max) * 100))));
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setIndexOpen((prev) => !prev);
        return;
      }
      if (event.key === 'Escape') {
        setNotifOpen(false);
        setMoreOpen(false);
        setMobileOpen(false);
      }
    };
    const onPointerDown = (event: MouseEvent) => {
      if (
        notifOpen &&
        notifContainerRef.current &&
        !notifContainerRef.current.contains(event.target as Node)
      ) {
        setNotifOpen(false);
      }
      if (
        moreOpen &&
        moreContainerRef.current &&
        !moreContainerRef.current.contains(event.target as Node)
      ) {
        setMoreOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('mousedown', onPointerDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('mousedown', onPointerDown);
    };
  }, [moreOpen, notifOpen]);

  const permittedDestinations: CommandIndexDestination[] = useMemo(() => {
    return ALL_NAV_ITEMS.filter((item) => {
      if (item.id === 'admin' && authRequired && currentUser) {
        return currentUser.role === 'OWNER' || currentUser.role === 'AUDITOR';
      }
      return true;
    });
  }, [authRequired, currentUser]);

  const primaryNavItems = useMemo(
    () => permittedDestinations.filter((item) => ALL_NAV_ITEMS.find((x) => x.id === item.id)?.primaryTop),
    [permittedDestinations]
  );

  const secondaryNavItems = useMemo(
    () => permittedDestinations.filter((item) => !ALL_NAV_ITEMS.find((x) => x.id === item.id)?.primaryTop),
    [permittedDestinations]
  );

  const activeMeta = useMemo(() => {
    const found = ALL_NAV_ITEMS.find((item) => item.id === activeSection);
    return found ?? ALL_NAV_ITEMS[0];
  }, [activeSection]);

  const handleSelectNav = (id: NavSection) => {
    onNavigate(id);
    setMobileOpen(false);
    setMoreOpen(false);
    setIndexOpen(false);
  };

  return (
    <div className="flex min-h-screen flex-col overflow-x-clip bg-[#F4F2E9] text-ink">
      {/* Horizontal Top Console Shell (No Left Sidebar) */}
      <header className="sticky top-0 z-30 border-b border-[hsl(var(--border))] bg-[hsl(var(--hero-bg))] text-[hsl(var(--foreground))] shadow-[0_12px_32px_rgba(0,0,0,0.32)]">
        {/* Scroll Progress Accent */}
        <div className="relative h-[3px] w-full bg-white/5" aria-hidden="true">
          <div
            className="h-full bg-[hsl(var(--primary))] transition-[width] duration-100"
            style={{ width: `${scrollPct}%` }}
          />
        </div>

        <div className="mx-auto max-w-[1440px] px-4 sm:px-6">
          {/* Top Utility Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 py-3">
            <div className="flex min-w-0 items-center gap-3">
              <IconButton
                iconName={mobileOpen ? 'close' : 'navigation'}
                label={mobileOpen ? 'Close navigation menu' : 'Open navigation menu'}
                onClick={() => setMobileOpen((prev) => !prev)}
                className="border-white/15 bg-[hsl(var(--nav-button))] text-[hsl(var(--foreground))] hover:border-[hsl(var(--primary))]/60 hover:bg-[#2A2A2A] lg:hidden"
              />

              <Link
                href="/"
                className="group inline-flex shrink-0 items-center gap-2.5 focus:outline-none"
                title="Return to MANTLE landing page"
              >
                <ShieldEmblem size="sm" animated={false} />
                <span className="font-display text-sm font-bold tracking-[0.2em] text-[hsl(var(--foreground))] transition-colors group-hover:text-[hsl(var(--primary))]">
                  MANTLE
                </span>
              </Link>

              <span className="hidden h-4 w-px bg-white/15 sm:inline-block" aria-hidden="true" />

              <div className="hidden min-w-0 items-center gap-2 sm:flex">
                <span className="shrink-0 rounded border border-[hsl(var(--primary))]/40 bg-[hsl(var(--background))] px-1.5 py-0.5 font-mono text-[10px] font-bold text-[hsl(var(--primary))]">
                  {activeMeta.indexNumber}
                </span>
                <span className="truncate font-display text-xs font-semibold tracking-wide text-[hsl(var(--foreground))]">
                  {activeMeta.label}
                </span>
              </div>
            </div>

            <div className="flex items-center gap-2 sm:gap-2.5">
              {/* Compact Command Search */}
              <div className="relative hidden md:block">
                <label htmlFor="mantle-global-search" className="sr-only">
                  Search runs, attacks, or findings
                </label>
                <span
                  className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]"
                  aria-hidden="true"
                >
                  <MantleIcon name="search" size={14} strokeWidth={1.9} />
                </span>
                <input
                  id="mantle-global-search"
                  type="search"
                  value={searchQuery}
                  onChange={(e) => onSearchChange(e.target.value)}
                  placeholder="Search attack ID, run ID..."
                  className="w-48 rounded-lg border border-white/15 bg-[hsl(var(--background))] py-1.5 pl-8 pr-7 text-xs text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:border-[hsl(var(--primary))] focus:outline-none lg:w-56"
                />
                {searchQuery ? (
                  <button
                    type="button"
                    aria-label="Clear search"
                    onClick={() => onSearchChange('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
                  >
                    <MantleIcon name="close" size={12} />
                  </button>
                ) : null}
              </div>

              {/* Authentic API Health Indicator */}
              <div
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-[11px] font-semibold ${
                  apiHealthy === true
                    ? 'border-[hsl(var(--primary))]/40 bg-[hsl(var(--background))] text-[hsl(var(--primary))]'
                    : apiHealthy === false
                    ? 'border-[hsl(var(--destructive))]/50 bg-[#2C1616] text-[#FF9B9B]'
                    : 'border-white/15 bg-[hsl(var(--background))] text-[hsl(var(--muted-foreground))]'
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    apiHealthy === true
                      ? 'bg-[hsl(var(--primary))] mantle-status-pulse'
                      : apiHealthy === false
                      ? 'bg-[hsl(var(--destructive))]'
                      : 'bg-[hsl(var(--muted-foreground))]'
                  }`}
                  aria-hidden="true"
                />
                <span className="hidden sm:inline">
                  {apiHealthy === true
                    ? 'API Ready'
                    : apiHealthy === false
                    ? 'API Offline'
                    : 'Checking API'}
                </span>
              </div>

              {/* Notifications Popover */}
              <div className="relative" ref={notifContainerRef}>
                <button
                  type="button"
                  onClick={() => setNotifOpen((v) => !v)}
                  aria-label="View security notifications"
                  aria-expanded={notifOpen}
                  aria-haspopup="true"
                  className="mantle-btn-press relative inline-flex h-8 w-8 items-center justify-center rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] text-[hsl(var(--foreground))] transition hover:border-[hsl(var(--primary))]/60"
                >
                  <MantleIcon name="notifications" size={16} strokeWidth={1.85} />
                  {notifications.length > 0 ? (
                    <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[hsl(var(--primary))] px-1 font-mono text-[10px] font-bold text-[hsl(var(--primary-foreground))]">
                      {notifications.length}
                    </span>
                  ) : null}
                </button>

                {notifOpen ? (
                  <div className="absolute right-0 z-50 mt-2 w-[min(21rem,calc(100vw-2rem))] rounded-xl border border-white/15 bg-[hsl(var(--background))] p-3.5 text-[hsl(var(--foreground))] shadow-2xl">
                    <div className="flex items-center justify-between border-b border-white/10 pb-2">
                      <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[hsl(var(--primary))]">
                        <MantleIcon name="notifications" size={13} />
                        <span>Recent Security Events</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => setNotifOpen(false)}
                        className="inline-flex items-center gap-1 text-xs text-[hsl(var(--muted-foreground))] hover:text-[hsl(var(--foreground))]"
                      >
                        <MantleIcon name="close" size={12} />
                        <span>Close</span>
                      </button>
                    </div>
                    {notifications.length === 0 ? (
                      <p className="py-5 text-center text-xs text-[hsl(var(--muted-foreground))]">
                        No recorded security notifications yet.
                      </p>
                    ) : (
                      <ul className="mt-2 max-h-64 space-y-2 overflow-y-auto">
                        {notifications.map((n) => (
                          <li
                            key={n.id}
                            className="rounded-lg border border-white/10 bg-[hsl(var(--hero-bg))] p-2.5 text-xs"
                          >
                            <div className="flex items-start gap-2">
                              <MantleIcon
                                name={
                                  n.tone === 'danger'
                                    ? 'blocked'
                                    : n.tone === 'warning'
                                    ? 'warning'
                                    : 'allowed'
                                }
                                size={14}
                                className={`mt-0.5 shrink-0 ${
                                  n.tone === 'danger'
                                    ? 'text-[hsl(var(--destructive))]'
                                    : n.tone === 'warning'
                                    ? 'text-warning'
                                    : 'text-[hsl(var(--primary))]'
                                }`}
                              />
                              <div className="min-w-0 flex-1">
                                <p className="font-semibold text-[hsl(var(--foreground))]">
                                  {n.title}
                                </p>
                                <p className="mt-0.5 text-[hsl(var(--muted-foreground))]">
                                  {n.detail}
                                </p>
                                {n.runId && onSelectRun ? (
                                  <button
                                    type="button"
                                    onClick={() => {
                                      onSelectRun(n.runId as string);
                                      setNotifOpen(false);
                                    }}
                                    className="mt-1.5 font-mono text-[11px] font-semibold text-[hsl(var(--primary))] hover:underline"
                                  >
                                    Inspect run {n.runId} →
                                  </button>
                                ) : null}
                              </div>
                            </div>
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                ) : null}
              </div>

              {/* Command Index Trigger */}
              <button
                type="button"
                onClick={() => setIndexOpen(true)}
                aria-label="Open Command Index Menu"
                className="mantle-btn-press inline-flex items-center gap-1.5 rounded-lg border border-white/15 bg-[hsl(var(--nav-button))] px-2.5 py-1.5 font-mono text-[11px] font-semibold text-[hsl(var(--foreground))] transition hover:border-[hsl(var(--primary))]/60"
              >
                <span>INDEX</span>
                <span className="hidden rounded bg-white/10 px-1 py-0.5 text-[9px] text-[hsl(var(--primary))] sm:inline">
                  ⌘K
                </span>
              </button>

              {/* Operator badge */}
              <div className="flex items-center gap-2 rounded-lg border border-white/15 bg-[hsl(var(--background))] px-2 py-1">
                <div className="flex h-6 w-6 items-center justify-center rounded-md bg-[hsl(var(--primary))] font-mono text-[10px] font-bold text-[hsl(var(--primary-foreground))]">
                  {(currentUser?.display_name || currentUser?.username || 'SE')
                    .slice(0, 2)
                    .toUpperCase()}
                </div>
                <div className="hidden xl:flex xl:items-center xl:gap-2">
                  <span className="text-xs font-medium text-[hsl(var(--foreground))]">
                    {currentUser?.display_name ?? 'Local Security Engineer'}
                  </span>
                  {currentUser?.role ? (
                    <span className="rounded border border-white/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[hsl(var(--primary))]">
                      {currentUser.role}
                    </span>
                  ) : null}
                </div>
                {authRequired && currentUser && onLogout ? (
                  <button
                    type="button"
                    onClick={onLogout}
                    className="rounded border border-white/15 px-2 py-0.5 text-[11px] font-medium text-[hsl(var(--foreground))] transition hover:border-[hsl(var(--destructive))]/60 hover:text-[#FF9B9B]"
                  >
                    Sign Out
                  </button>
                ) : null}
              </div>
            </div>
          </div>

          {/* Primary Horizontal Navigation Bar (Desktop/Laptop, No Sidebar) */}
          <nav
            aria-label="Primary navigation"
            className="hidden items-center justify-between gap-3 py-2 lg:flex"
          >
            <div className="flex min-w-0 flex-1 items-center gap-1 overflow-x-auto">
              {primaryNavItems.map((item) => {
                const active = activeSection === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => handleSelectNav(item.id)}
                    aria-current={active ? 'page' : undefined}
                    className={`mantle-btn-press inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded-lg px-3 py-1.5 text-xs font-medium transition ${
                      active
                        ? 'bg-[hsl(var(--primary))] font-semibold text-[hsl(var(--primary-foreground))] shadow-[0_0_18px_-6px_hsla(119,99%,46%,0.6)]'
                        : 'text-[hsl(var(--muted-foreground))] hover:bg-white/5 hover:text-[hsl(var(--foreground))]'
                    }`}
                  >
                    <MantleIcon name={item.iconName} size={14} strokeWidth={1.9} />
                    <span>{item.label}</span>
                    {item.id === 'approvals' && pendingApprovalsCount > 0 ? (
                      <span
                        className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] font-bold ${
                          active
                            ? 'bg-black/20 text-[hsl(var(--primary-foreground))]'
                            : 'bg-[hsl(var(--primary))]/20 text-[hsl(var(--primary))]'
                        }`}
                      >
                        {pendingApprovalsCount}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </div>

            {/* Secondary Workspace Routes Dropdown */}
            <div className="relative shrink-0" ref={moreContainerRef}>
              <button
                type="button"
                onClick={() => setMoreOpen((v) => !v)}
                aria-expanded={moreOpen}
                aria-haspopup="true"
                className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition ${
                  secondaryNavItems.some((s) => s.id === activeSection)
                    ? 'border-[hsl(var(--primary))]/60 bg-[hsl(var(--background))] text-[hsl(var(--primary))]'
                    : 'border-white/15 bg-[hsl(var(--nav-button))] text-[hsl(var(--foreground))] hover:border-white/30'
                }`}
              >
                <span>Workspace</span>
                <MantleIcon name="chevron-right" size={12} className={moreOpen ? 'rotate-90 transition' : 'transition'} />
              </button>

              {moreOpen ? (
                <div className="absolute right-0 z-50 mt-2 w-56 rounded-xl border border-white/15 bg-[hsl(var(--background))] p-1.5 shadow-2xl">
                  {secondaryNavItems.map((item) => {
                    const active = activeSection === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => handleSelectNav(item.id)}
                        className={`flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-left text-xs transition ${
                          active
                            ? 'bg-[hsl(var(--primary))] font-semibold text-[hsl(var(--primary-foreground))]'
                            : 'text-[hsl(var(--foreground))] hover:bg-white/5'
                        }`}
                      >
                        <MantleIcon name={item.iconName} size={14} />
                        <span className="flex-1">{item.label}</span>
                        <span className="font-mono text-[10px] opacity-70">
                          {item.indexNumber}
                        </span>
                      </button>
                    );
                  })}
                </div>
              ) : null}
            </div>
          </nav>

          {/* Mobile Responsive Dropdown + Search (No Left Sidebar) */}
          <div className="pb-2.5 lg:hidden">
            <div className="relative mt-2 md:hidden">
              <label htmlFor="mantle-mobile-search" className="sr-only">
                Search runs, attacks, or findings
              </label>
              <span
                className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-[hsl(var(--muted-foreground))]"
                aria-hidden="true"
              >
                <MantleIcon name="search" size={14} strokeWidth={1.9} />
              </span>
              <input
                id="mantle-mobile-search"
                type="search"
                value={searchQuery}
                onChange={(e) => onSearchChange(e.target.value)}
                placeholder="Search attack ID, run ID..."
                className="w-full rounded-lg border border-white/15 bg-[hsl(var(--background))] py-1.5 pl-8 pr-3 text-xs text-[hsl(var(--foreground))] placeholder:text-[hsl(var(--muted-foreground))] focus:border-[hsl(var(--primary))] focus:outline-none"
              />
            </div>

            {mobileOpen ? (
              <nav
                aria-label="Mobile console navigation"
                className="mt-2.5 grid grid-cols-2 gap-1.5 rounded-xl border border-white/15 bg-[hsl(var(--background))] p-2.5"
              >
                {permittedDestinations.map((item) => {
                  const active = activeSection === item.id;
                  return (
                    <button
                      key={item.id}
                      type="button"
                      onClick={() => handleSelectNav(item.id)}
                      className={`flex items-center gap-2 rounded-lg px-2.5 py-2 text-left text-xs font-medium transition ${
                        active
                          ? 'bg-[hsl(var(--primary))] font-semibold text-[hsl(var(--primary-foreground))]'
                          : 'text-[hsl(var(--foreground))] hover:bg-white/5'
                      }`}
                    >
                      <MantleIcon name={item.iconName} size={14} className="shrink-0" />
                      <span className="truncate">{item.label}</span>
                    </button>
                  );
                })}
              </nav>
            ) : null}
          </div>
        </div>
      </header>

      {/* Main Content Area */}
      <div className="mantle-paper-grid flex min-w-0 flex-1 flex-col">
        <main
          key={activeSection}
          className="mantle-section-enter mx-auto w-full max-w-[1440px] flex-1 p-4 sm:p-6"
        >
          {children}
        </main>
      </div>

      {/* Full-Screen Command Index Overlay */}
      <CommandIndexOverlay
        open={indexOpen}
        activeSection={activeSection}
        destinations={permittedDestinations}
        apiHealthy={apiHealthy}
        pendingApprovalsCount={pendingApprovalsCount}
        onSelect={handleSelectNav}
        onClose={() => setIndexOpen(false)}
      />
    </div>
  );
};
