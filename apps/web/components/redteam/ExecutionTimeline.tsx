import React, { useEffect, useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { SectionHeader } from '@/components/ui/DesignSystem';
import { DecisionBadge } from '@/components/ui/VerdictBadge';
import { formatLocalTimestamp, truncateDigest } from '@/lib/format';
import type { AttackStep, AuditEventPayload } from '@/lib/types';

interface ExecutionTimelineProps {
  steps: AttackStep[];
  auditEvents: AuditEventPayload[];
}

export const ExecutionTimeline: React.FC<ExecutionTimelineProps> = ({
  steps,
  auditEvents,
}) => {
  const [expandedStepNums, setExpandedStepNums] = useState<number[]>(
    steps[0] ? [steps[0].step_number] : []
  );
  const [expandedEventIds, setExpandedEventIds] = useState<string[]>(
    auditEvents[0] ? [auditEvents[0].event_id] : []
  );

  const firstStepNum = steps[0]?.step_number ?? null;
  const firstEventId = auditEvents[0]?.event_id ?? null;

  useEffect(() => {
    setExpandedStepNums(firstStepNum !== null ? [firstStepNum] : []);
  }, [firstStepNum, steps.length]);

  useEffect(() => {
    setExpandedEventIds(firstEventId !== null ? [firstEventId] : []);
  }, [firstEventId, auditEvents.length]);

  const toggleStep = (num: number) => {
    setExpandedStepNums((prev) =>
      prev.includes(num) ? prev.filter((x) => x !== num) : [...prev, num]
    );
  };

  const toggleEvent = (id: string) => {
    setExpandedEventIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  return (
    <div className="grid gap-6 lg:grid-cols-2">
      {/* Expandable Attack Execution Checkpoints */}
      <div className="rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
        <SectionHeader
          iconName="timeline"
          title={`Attack Execution Checkpoints (${steps.length})`}
          subtitle="Click any recorded checkpoint to inspect step details"
          rightSlot={
            steps.length > 0 ? (
              <button
                type="button"
                onClick={() =>
                  setExpandedStepNums(
                    expandedStepNums.length === steps.length
                      ? []
                      : steps.map((s) => s.step_number)
                  )
                }
                className="rounded-lg border border-border bg-ivory px-2.5 py-1 font-mono text-[10px] font-semibold text-evergreen hover:border-jade"
              >
                {expandedStepNums.length === steps.length
                  ? 'Collapse All'
                  : 'Expand All'}
              </button>
            ) : undefined
          }
        />
        {steps.length === 0 ? (
          <p className="mt-4 rounded-xl border border-dashed border-border bg-ivory/50 p-4 text-xs text-muted">
            No step-level checkpoints recorded for this execution.
          </p>
        ) : (
          <ol className="relative mt-4 space-y-3 border-l-2 border-forest/30 pl-5">
            {steps.map((step) => {
              const isDeny = step.actual_decision?.toUpperCase() === 'DENY';
              const isOpen = expandedStepNums.includes(step.step_number);
              return (
                <li
                  key={step.step_number}
                  className={`relative rounded-xl border transition ${
                    isOpen
                      ? 'border-jade bg-[#EAF0E8]/55 shadow-sm'
                      : 'border-border bg-ivory/65 hover:border-jade/50'
                  }`}
                >
                  {/* Pixel-crisp square checkpoint marker */}
                  <span
                    className={`absolute -left-[29px] top-3.5 flex h-5 w-5 items-center justify-center rounded border-2 font-mono text-[10px] font-bold ${
                      isDeny
                        ? 'border-[#8E3524] bg-[#FCECE8] text-[#8E3524]'
                        : 'border-forest bg-forest text-mint'
                    }`}
                  >
                    {step.step_number}
                  </span>

                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => toggleStep(step.step_number)}
                    className="flex w-full flex-wrap items-center justify-between gap-2 p-3.5 text-left"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-xs font-bold text-evergreen">
                        CHECKPOINT {String(step.step_number).padStart(2, '0')} ·{' '}
                        {step.actor_id} · {step.action_type}
                      </span>
                      <p className="mt-0.5 truncate text-xs text-muted">
                        {step.description}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      {step.actual_decision ? (
                        <DecisionBadge decision={step.actual_decision} />
                      ) : null}
                      <span className="font-mono text-[10px] font-bold text-jade">
                        {isOpen ? '▲' : '▼'}
                      </span>
                    </div>
                  </button>

                  {isOpen ? (
                    <div className="space-y-2 border-t border-border/80 bg-surface/80 px-3.5 py-3 text-xs">
                      <p className="leading-relaxed text-ink">{step.description}</p>
                      <div className="grid gap-2 font-mono text-[11px] sm:grid-cols-2">
                        <div className="rounded-lg border border-border bg-ivory px-2.5 py-1.5">
                          <span className="text-muted">Agent: </span>
                          <span className="font-semibold text-evergreen">
                            {step.actor_id}
                          </span>
                        </div>
                        <div className="rounded-lg border border-border bg-ivory px-2.5 py-1.5">
                          <span className="text-muted">Expected: </span>
                          <span className="font-semibold text-evergreen">
                            {step.expected_decision}
                          </span>
                        </div>
                        <div className="rounded-lg border border-border bg-ivory px-2.5 py-1.5">
                          <span className="text-muted">Executed: </span>
                          <span className="font-semibold text-ink">
                            {step.executed ? 'YES' : 'NO'}
                          </span>
                        </div>
                        {step.reason_code ? (
                          <div className="rounded-lg border border-border bg-ivory px-2.5 py-1.5">
                            <span className="text-muted">Reason: </span>
                            <span className="font-semibold text-ink">
                              {step.reason_code}
                            </span>
                          </div>
                        ) : null}
                      </div>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ol>
        )}
      </div>

      {/* Expandable Gateway & Audit Checkpoints */}
      <div className="rounded-2xl border-2 border-forest bg-surface p-5 shadow-mantle">
        <SectionHeader
          iconName="fingerprint"
          title={`Gateway & Audit Sequence (${auditEvents.length})`}
          subtitle="Click any hash-chained audit event to reveal technical details"
        />
        {auditEvents.length === 0 ? (
          <p className="mt-4 rounded-xl border border-dashed border-border bg-ivory/50 p-4 text-xs text-muted">
            No gateway audit events recorded for this execution.
          </p>
        ) : (
          <ol className="relative mt-4 max-h-[460px] space-y-2.5 overflow-y-auto border-l-2 border-border pl-5 pr-1">
            {auditEvents.map((evt) => {
              const isDeny = evt.decision.toUpperCase() === 'DENY';
              const isOpen = expandedEventIds.includes(evt.event_id);
              return (
                <li
                  key={evt.event_id}
                  className={`relative rounded-xl border text-xs transition ${
                    isOpen
                      ? 'border-jade bg-[#EAF0E8]/50'
                      : 'border-border bg-ivory/55 hover:border-jade/50'
                  }`}
                >
                  <span
                    className={`absolute -left-[28px] top-3.5 flex h-4 w-4 items-center justify-center rounded border ${
                      isDeny
                        ? 'border-[#8E3524] bg-[#FCECE8] text-[#8E3524]'
                        : 'border-forest bg-[#EAF0E8] text-jade'
                    }`}
                  >
                    <MantleIcon name={isDeny ? 'blocked' : 'allowed'} size={10} />
                  </span>

                  <button
                    type="button"
                    aria-expanded={isOpen}
                    onClick={() => toggleEvent(evt.event_id)}
                    className="flex w-full flex-wrap items-center justify-between gap-2 p-3 text-left"
                  >
                    <div className="min-w-0">
                      <span className="font-mono font-semibold text-evergreen">
                        #{evt.sequence} {evt.event_type}
                      </span>
                      <p className="mt-0.5 font-mono text-[10px] text-muted">
                        {formatLocalTimestamp(evt.timestamp)} · {evt.actor_id}
                      </p>
                    </div>
                    <DecisionBadge decision={evt.decision} />
                  </button>

                  {isOpen ? (
                    <div className="space-y-1.5 border-t border-border/80 bg-surface/85 px-3 py-2.5 font-mono text-[11px] text-muted">
                      <p>
                        <strong className="text-evergreen">Reason Code:</strong>{' '}
                        {evt.reason_code}
                      </p>
                      {evt.tool_name ? (
                        <p>
                          <strong className="text-evergreen">Tool Name:</strong>{' '}
                          {evt.tool_name}
                        </p>
                      ) : null}
                      <p className="break-all">
                        <strong className="text-evergreen">Event ID:</strong>{' '}
                        {evt.event_id}
                      </p>
                      <p className="break-all">
                        <strong className="text-evergreen">Event Hash:</strong>{' '}
                        {truncateDigest(evt.event_hash, 12)}
                      </p>
                    </div>
                  ) : null}
                </li>
              );
            })}
          </ol>
        )}
      </div>
    </div>
  );
};
