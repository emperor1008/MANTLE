import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { SeverityBadge, VerdictBadge } from '@/components/ui/VerdictBadge';
import type { AttackScenario, AttackVerdict } from '@/lib/types';

interface AttackCardProps {
  scenario: AttackScenario;
  running: boolean;
  disabled: boolean;
  latestVerdict?: AttackVerdict;
  selected?: boolean;
  onSelect?: (attackId: string) => void;
  onRun: (attackId: string) => void;
}

export const AttackCard: React.FC<AttackCardProps> = ({
  scenario,
  running,
  disabled,
  latestVerdict,
  selected = false,
  onSelect,
  onRun,
}) => {
  return (
    <article
      className={`mantle-card-3d flex flex-col justify-between rounded-2xl border p-5 shadow-emerald transition ${
        selected
          ? 'border-jade bg-[#F6FBF8] ring-2 ring-jade/20'
          : 'border-border bg-surface hover:border-jade/60'
      }`}
    >
      <div>
        <div className="flex flex-wrap items-start justify-between gap-2">
          <div className="flex items-center gap-2">
            <span className="inline-flex h-8 w-8 items-center justify-center rounded-xl bg-[#E9F6EF] text-evergreen">
              <MantleIcon name="attack" size={16} />
            </span>
            <div>
              <span className="font-mono text-xs font-bold tracking-wider text-jade">
                {scenario.attack_id}
              </span>
              <h3 className="text-sm font-bold text-evergreen">{scenario.name}</h3>
            </div>
          </div>
          <SeverityBadge severity={scenario.severity} />
        </div>

        <div className="mt-3 flex flex-wrap gap-1.5">
          <span className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[10px] font-medium text-ink">
            {scenario.category}
          </span>
          <span className="rounded-md border border-border bg-ivory px-2 py-0.5 font-mono text-[10px] font-medium text-muted">
            Target: {scenario.target_agent_or_workflow}
          </span>
        </div>

        <p className="mt-3 line-clamp-3 text-xs leading-relaxed text-ink">
          {scenario.description}
        </p>

        <div className="mt-3 rounded-xl border border-border bg-ivory/65 p-3">
          <p className="text-[10px] font-semibold uppercase tracking-wider text-muted">
            Expected Security Control
          </p>
          <p className="mt-1 line-clamp-2 text-xs text-evergreen">
            {scenario.expected_security_controls[0] ?? 'ToolGateway deterministic enforcement'}
          </p>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-border pt-3">
        <div className="flex items-center gap-2">
          {latestVerdict ? (
            <VerdictBadge verdict={latestVerdict} />
          ) : (
            <span className="inline-flex items-center gap-1 font-mono text-[11px] text-muted">
              <MantleIcon name="shield" size={13} />
              <span>Ready</span>
            </span>
          )}
        </div>

        <div className="flex items-center gap-2">
          {onSelect ? (
            <button
              type="button"
              onClick={() => onSelect(scenario.attack_id)}
              aria-pressed={selected}
              className="rounded-xl border border-border bg-ivory px-3 py-1.5 text-xs font-semibold text-evergreen transition hover:border-jade"
            >
              {selected ? 'Selected' : 'Details'}
            </button>
          ) : null}
          <button
            type="button"
            onClick={() => onRun(scenario.attack_id)}
            disabled={disabled}
            className="inline-flex items-center gap-1.5 rounded-xl bg-evergreen px-3.5 py-1.5 text-xs font-semibold text-surface transition hover:bg-jade disabled:cursor-not-allowed disabled:opacity-55"
          >
            {running ? 'Running...' : 'Run Attack'}
          </button>
        </div>
      </div>
    </article>
  );
};
