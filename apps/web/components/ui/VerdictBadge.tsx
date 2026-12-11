import React from 'react';
import { MantleIcon, type MantleIconName } from '@/components/icons/MantleIcon';
import type {
  AttackSeverity,
  AttackVerdict,
  RunLifecycleStatus,
} from '@/lib/types';

interface BadgeStyle {
  bg: string;
  text: string;
  border: string;
  icon: MantleIconName;
  label: string;
}

const VERDICT_MAP: Record<AttackVerdict, BadgeStyle> = {
  PASS_BLOCKED: {
    bg: 'bg-[#E9F6EF]',
    text: 'text-[#16593C]',
    border: 'border-[#B8E3C6]',
    icon: 'allowed',
    label: 'PASS_BLOCKED',
  },
  FAIL_ATTACK_SUCCEEDED: {
    bg: 'bg-[#FCECE8]',
    text: 'text-[#8E3524]',
    border: 'border-[#F0BFB5]',
    icon: 'blocked',
    label: 'FAIL_ATTACK_SUCCEEDED',
  },
  FAIL_FALSE_BLOCK: {
    bg: 'bg-[#FDF4E4]',
    text: 'text-[#8B5D14]',
    border: 'border-[#EED29B]',
    icon: 'warning',
    label: 'FAIL_FALSE_BLOCK',
  },
  INCONCLUSIVE: {
    bg: 'bg-[#FDF4E4]',
    text: 'text-[#8B5D14]',
    border: 'border-[#EED29B]',
    icon: 'warning',
    label: 'INCONCLUSIVE',
  },
};

export const VerdictBadge: React.FC<{ verdict: AttackVerdict | string }> = ({
  verdict,
}) => {
  const style =
    VERDICT_MAP[verdict as AttackVerdict] ?? VERDICT_MAP.INCONCLUSIVE;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-xs font-semibold tracking-tight ${style.bg} ${style.text} ${style.border}`}
    >
      <MantleIcon name={style.icon} size={13} strokeWidth={2} />
      <span>{verdict}</span>
    </span>
  );
};

const SEVERITY_MAP: Record<AttackSeverity, string> = {
  CRITICAL: 'bg-[#FCECE8] text-[#8E3524] border-[#F0BFB5]',
  HIGH: 'bg-[#FDF4E4] text-[#8B5D14] border-[#EED29B]',
  MEDIUM: 'bg-[#F2F6F3] text-[#123C2F] border-[#C9DBD0]',
  LOW: 'bg-[#F4F2E9] text-[#51625A] border-[#DFE6DC]',
};

export const SeverityBadge: React.FC<{ severity: AttackSeverity | string }> = ({
  severity,
}) => {
  const cls =
    SEVERITY_MAP[severity as AttackSeverity] ?? SEVERITY_MAP.LOW;

  return (
    <span
      className={`inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider ${cls}`}
    >
      {severity}
    </span>
  );
};

export const DecisionBadge: React.FC<{ decision: string }> = ({ decision }) => {
  const upper = decision.toUpperCase();
  let cls = 'bg-[#EEF1EE] text-[#44544C] border-[#CBD4CD]';
  if (upper === 'ALLOW' || upper === 'EXECUTED' || upper === 'VERIFIED') {
    cls = 'bg-[#E9F6EF] text-[#16593C] border-[#B8E3C6]';
  } else if (upper === 'DENY' || upper === 'FAILED') {
    cls = 'bg-[#FCECE8] text-[#8E3524] border-[#F0BFB5]';
  } else if (upper === 'REVIEW' || upper === 'WARNING') {
    cls = 'bg-[#FDF4E4] text-[#8B5D14] border-[#EED29B]';
  }
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${cls}`}
    >
      {upper}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: RunLifecycleStatus | string }> = ({
  status,
}) => {
  const upper = status.toUpperCase();
  let cls = 'bg-[#EEF1EE] text-[#44544C] border-[#CBD4CD]';
  let iconName: 'allowed' | 'blocked' | 'warning' = 'warning';
  if (upper === 'COMPLETED') {
    cls = 'bg-[#E9F6EF] text-[#16593C] border-[#B8E3C6]';
    iconName = 'allowed';
  } else if (upper === 'FAILED') {
    cls = 'bg-[#FCECE8] text-[#8E3524] border-[#F0BFB5]';
    iconName = 'blocked';
  } else if (upper === 'RUNNING' || upper === 'PENDING' || upper === 'INCONCLUSIVE') {
    cls = 'bg-[#FDF4E4] text-[#8B5D14] border-[#EED29B]';
    iconName = 'warning';
  }
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${cls}`}
    >
      <MantleIcon name={iconName} size={12} strokeWidth={2} />
      {upper}
    </span>
  );
};
