import React, { useEffect } from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import {
  PixelSceneArtwork,
  type PixelSceneId,
} from '@/components/pixel/PixelSecurityWorld';
import { Modal } from '@/components/ui/Modal';

export interface PageHeaderProps {
  eyebrow?: string;
  sectionNumber?: string;
  scene?: PixelSceneId;
  title: string;
  subtitle?: string;
  iconName: MantleIconName;
  actions?: React.ReactNode;
}

export const SectionTag: React.FC<{
  code: string;
  label: string;
  tone?: 'light' | 'dark';
}> = ({ code, label, tone = 'light' }) => (
  <span
    className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1 font-mono text-[11px] font-bold uppercase tracking-[0.14em] ${
      tone === 'dark'
        ? 'border-[hsl(var(--primary))]/35 bg-[hsl(var(--hero-bg))] text-[hsl(var(--primary))]'
        : 'border-forest/25 bg-surface text-evergreen shadow-sm'
    }`}
  >
    <span className="shrink-0 text-jade">§ {code}</span>
    <span className="min-w-0">— {label}</span>
  </span>
);

export const PageHeader: React.FC<PageHeaderProps> = ({
  eyebrow,
  sectionNumber,
  scene,
  title,
  subtitle,
  iconName,
  actions,
}) => {
  return (
    <section className="overflow-hidden rounded-2xl border border-[hsl(var(--border))] bg-[hsl(var(--hero-bg))] text-[hsl(var(--foreground))] shadow-[0_14px_34px_rgba(0,0,0,0.18)]">
      <div className="flex flex-col justify-between gap-4 p-5 sm:flex-row sm:items-center sm:p-6">
        <div className="flex min-w-0 items-start gap-4">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-white/15 bg-[hsl(var(--background))] text-[hsl(var(--primary))]">
            <MantleIcon name={iconName} size={21} strokeWidth={1.85} />
          </div>
          <div className="min-w-0 space-y-1">
            {(sectionNumber || eyebrow) ? (
              <div className="flex flex-wrap items-center gap-2.5">
                {sectionNumber ? (
                  <span className="shrink-0 rounded border border-[hsl(var(--primary))]/40 bg-[hsl(var(--background))] px-2 py-0.5 font-mono text-[10px] font-bold text-[hsl(var(--primary))]">
                    § {sectionNumber}
                  </span>
                ) : null}
                {eyebrow ? (
                  <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.16em] text-[hsl(var(--muted-foreground))]">
                    {eyebrow}
                  </p>
                ) : null}
              </div>
            ) : null}
            <h1 className="font-display text-xl font-bold tracking-tight text-[hsl(var(--foreground))] sm:text-2xl">
              {title}
            </h1>
            {subtitle ? (
              <p className="max-w-3xl text-sm text-[hsl(var(--muted-foreground))]">{subtitle}</p>
            ) : null}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          {scene ? (
            <div className="hidden overflow-hidden rounded-xl border border-white/15 sm:block">
              <PixelSceneArtwork scene={scene} className="h-12 w-28" />
            </div>
          ) : null}
          {actions}
        </div>
      </div>
    </section>
  );
};

export interface SectionHeaderProps {
  title: string;
  subtitle?: string;
  iconName?: MantleIconName;
  rightSlot?: React.ReactNode;
}

export const SectionHeader: React.FC<SectionHeaderProps> = ({
  title,
  subtitle,
  iconName,
  rightSlot,
}) => {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border pb-3">
      <div className="flex items-center gap-2.5">
        {iconName ? (
          <MantleIcon name={iconName} size={18} className="text-jade" />
        ) : null}
        <div>
          <h2 className="text-sm font-bold text-evergreen">{title}</h2>
          {subtitle ? <p className="text-xs text-muted">{subtitle}</p> : null}
        </div>
      </div>
      {rightSlot ? <div className="flex items-center gap-2">{rightSlot}</div> : null}
    </div>
  );
};

export type ButtonVariant = 'primary' | 'secondary' | 'subtle' | 'danger' | 'dark' | 'jade';
export type ButtonSize = 'sm' | 'md';

export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  leftIcon?: MantleIconName;
  loading?: boolean;
}

const BUTTON_VARIANTS: Record<ButtonVariant, string> = {
  primary:
    'bg-evergreen text-surface border border-transparent hover:bg-forest shadow-sm',
  secondary:
    'bg-ivory text-evergreen border border-border hover:border-jade hover:bg-surface',
  subtle:
    'bg-[#EAF0E8] text-evergreen border border-[#B8E3C6] hover:bg-[#DDE9DE]',
  danger:
    'bg-[#FCECE8] text-[#8E3524] border border-[#F0BFB5] hover:bg-[#F9DFD9]',
  dark:
    'bg-forest text-mint border-2 border-mint/55 hover:bg-evergreen hover:border-mint hover:text-surface shadow-[3px_3px_0px_#081C16]',
  jade:
    'bg-jade text-surface border-2 border-mint hover:bg-[#1e6d50] shadow-[3px_3px_0px_#081C16]',
};

const BUTTON_SIZES: Record<ButtonSize, string> = {
  sm: 'px-3 py-1.5 text-xs',
  md: 'px-4 py-2 text-xs',
};

export const Button: React.FC<ButtonProps> = ({
  variant = 'secondary',
  size = 'md',
  leftIcon,
  loading = false,
  disabled,
  className = '',
  children,
  type = 'button',
  ...rest
}) => {
  return (
    <button
      type={type}
      disabled={disabled || loading}
      className={`mantle-btn-press inline-flex items-center justify-center gap-1.5 rounded-xl font-semibold transition focus:outline-none focus:ring-2 focus:ring-jade/40 disabled:cursor-not-allowed disabled:opacity-55 ${BUTTON_VARIANTS[variant]} ${BUTTON_SIZES[size]} ${className}`}
      {...rest}
    >
      {leftIcon ? (
        <MantleIcon
          name={leftIcon}
          size={size === 'sm' ? 14 : 15}
          className={variant === 'primary' ? 'text-mint' : undefined}
        />
      ) : null}
      <span>{children}</span>
    </button>
  );
};

export interface IconButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement> {
  iconName: MantleIconName;
  label: string;
  size?: 'sm' | 'md';
  active?: boolean;
}

export const IconButton: React.FC<IconButtonProps> = ({
  iconName,
  label,
  size = 'md',
  active = false,
  className = '',
  type = 'button',
  ...rest
}) => {
  const dims = size === 'sm' ? 'h-8 w-8' : 'h-9 w-9';
  return (
    <button
      type={type}
      aria-label={label}
      title={label}
      className={`mantle-btn-press inline-flex items-center justify-center rounded-xl border transition focus:outline-none focus:ring-2 focus:ring-jade/40 disabled:cursor-not-allowed disabled:opacity-50 ${dims} ${
        active
          ? 'border-jade bg-evergreen text-mint'
          : 'border-border bg-ivory text-evergreen hover:border-jade hover:bg-surface'
      } ${className}`}
      {...rest}
    >
      <MantleIcon name={iconName} size={size === 'sm' ? 15 : 17} />
    </button>
  );
};

export interface FilterPillOption<T extends string> {
  id: T;
  label: string;
  count?: number;
}

export function FilterPills<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
}: {
  options: Array<FilterPillOption<T>>;
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2" role="tablist" aria-label={ariaLabel}>
      {options.map((opt) => {
        const active = value === opt.id;
        return (
          <button
            key={opt.id}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onChange(opt.id)}
            className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-semibold transition focus:outline-none focus:ring-2 focus:ring-jade/40 ${
              active
                ? 'border-jade bg-evergreen text-surface'
                : 'border-border bg-ivory text-evergreen hover:border-jade hover:bg-surface'
            }`}
          >
            <span>{opt.label}</span>
            {typeof opt.count === 'number' ? (
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] ${
                  active ? 'bg-forest text-mint' : 'bg-surface text-muted'
                }`}
              >
                {opt.count}
              </span>
            ) : null}
          </button>
        );
      })}
    </div>
  );
}

export const LoadingSkeleton: React.FC<{
  variant?: 'cards' | 'table' | 'panel';
  rows?: number;
}> = ({ variant = 'panel', rows = 3 }) => {
  if (variant === 'cards') {
    return (
      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3" aria-busy="true" aria-label="Loading">
        {Array.from({ length: rows }).map((_, i) => (
          <div
            key={i}
            className="h-44 animate-pulse rounded-2xl border border-border bg-surface p-5"
          >
            <div className="h-4 w-1/3 rounded bg-[#EAF0E8]" />
            <div className="mt-3 h-3 w-2/3 rounded bg-ivory" />
            <div className="mt-2 h-3 w-1/2 rounded bg-ivory" />
          </div>
        ))}
      </div>
    );
  }
  if (variant === 'table') {
    return (
      <div className="rounded-2xl border border-border bg-surface p-5 shadow-emerald" aria-busy="true" aria-label="Loading">
        <div className="space-y-3">
          {Array.from({ length: rows }).map((_, i) => (
            <div key={i} className="h-9 animate-pulse rounded-xl bg-ivory" />
          ))}
        </div>
      </div>
    );
  }
  return (
    <div
      aria-busy="true"
      aria-label="Loading"
      className="h-36 animate-pulse rounded-2xl border border-border bg-surface p-6"
    />
  );
};

export const EmptyState: React.FC<{
  iconName?: MantleIconName;
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ iconName = 'evidence', title, description, action }) => {
  return (
    <div className="rounded-2xl border border-dashed border-[#B8E3C6] bg-surface p-8 text-center shadow-emerald">
      <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-2xl bg-[#EAF0E8] text-evergreen">
        <MantleIcon name={iconName} size={23} />
      </div>
      <h3 className="mt-4 text-base font-bold text-evergreen">{title}</h3>
      <p className="mx-auto mt-1.5 max-w-lg text-xs leading-relaxed text-muted">
        {description}
      </p>
      {action ? (
        <div className="mt-5 flex flex-wrap justify-center gap-3">{action}</div>
      ) : null}
    </div>
  );
};

export const SideDrawer: React.FC<{
  open: boolean;
  title: string;
  subtitle?: string;
  iconName?: MantleIconName;
  onClose: () => void;
  children: React.ReactNode;
}> = ({ open, title, subtitle, iconName = 'findings', onClose, children }) => {
  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-forest/55 backdrop-blur-[1px]">
      <div
        className="flex-1"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="mantle-drawer-enter flex h-full w-full max-w-xl flex-col border-l border-border bg-surface shadow-emerald-lg"
      >
        <div className="flex items-start justify-between gap-3 border-b border-border bg-ivory/65 px-5 py-4">
          <div className="flex items-center gap-3 min-w-0">
            <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-evergreen text-mint">
              <MantleIcon name={iconName} size={18} />
            </span>
            <div className="min-w-0">
              <h2 className="truncate text-base font-bold text-evergreen">{title}</h2>
              {subtitle ? (
                <p className="truncate text-xs text-muted">{subtitle}</p>
              ) : null}
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close details drawer"
            className="inline-flex items-center gap-1 rounded-lg border border-border bg-surface px-2.5 py-1 text-xs font-semibold text-evergreen transition hover:border-jade"
          >
            <MantleIcon name="close" size={14} />
            <span>Close</span>
          </button>
        </div>
        <div className="flex-1 overflow-y-auto p-5">{children}</div>
      </aside>
    </div>
  );
};

export const ConfirmDialog: React.FC<{
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  cancelLabel?: string;
  tone?: 'danger' | 'primary';
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}> = ({
  open,
  title,
  description,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  tone = 'primary',
  busy = false,
  onConfirm,
  onCancel,
}) => {
  return (
    <Modal open={open} title={title} onClose={onCancel}>
      <div className="space-y-4">
        <div className="flex items-start gap-3 rounded-xl border border-border bg-ivory/75 p-4 text-xs text-ink">
          <MantleIcon
            name={tone === 'danger' ? 'warning' : 'shield'}
            size={18}
            className={tone === 'danger' ? 'mt-0.5 text-danger' : 'mt-0.5 text-jade'}
          />
          <p className="leading-relaxed">{description}</p>
        </div>
        <div className="flex justify-end gap-2">
          <Button variant="secondary" onClick={onCancel} disabled={busy}>
            {cancelLabel}
          </Button>
          <Button
            variant={tone === 'danger' ? 'danger' : 'primary'}
            onClick={onConfirm}
            loading={busy}
            leftIcon={tone === 'danger' ? 'warning' : 'check'}
          >
            {confirmLabel}
          </Button>
        </div>
      </div>
    </Modal>
  );
};

export const Tooltip: React.FC<{
  text: string;
  children: React.ReactNode;
}> = ({ text, children }) => {
  return (
    <span className="group/tip relative inline-flex">
      {children}
      <span
        role="tooltip"
        className="pointer-events-none absolute bottom-full left-1/2 z-40 mb-1.5 hidden -translate-x-1/2 whitespace-nowrap rounded-lg border border-[#245947] bg-forest px-2.5 py-1 font-mono text-[10px] font-medium text-surface shadow-md group-hover/tip:block group-focus-within/tip:block"
      >
        {text}
      </span>
    </span>
  );
};
