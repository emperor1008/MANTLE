import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';

interface ErrorBannerProps {
  title?: string;
  message: string;
  onRetry?: () => void;
  onDismiss?: () => void;
}

export const ErrorBanner: React.FC<ErrorBannerProps> = ({
  title = 'Backend Request Error',
  message,
  onRetry,
  onDismiss,
}) => {
  return (
    <div
      role="alert"
      className="flex flex-col gap-3 rounded-xl border border-[#F0BFB5] bg-[#FCECE8] px-4 py-3 text-sm text-[#8E3524] sm:flex-row sm:items-center sm:justify-between"
    >
      <div className="flex min-w-0 items-start gap-2.5">
        <MantleIcon name="warning" size={18} className="mt-0.5 text-[#D66B55]" />
        <div className="min-w-0">
          <p className="font-semibold">{title}</p>
          <p className="mt-0.5 break-words text-xs">{message}</p>
        </div>
      </div>
      <div className="flex shrink-0 items-center gap-2">
        {onRetry ? (
          <button
            type="button"
            onClick={onRetry}
            className="rounded-lg border border-[#D66B55] bg-surface px-3 py-1.5 text-xs font-semibold text-[#8E3524] transition hover:bg-[#F4F2E9] focus:outline-none focus:ring-2 focus:ring-jade"
          >
            Retry
          </button>
        ) : null}
        {onDismiss ? (
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss error banner"
            className="rounded-lg border border-[#F0BFB5] bg-surface/80 px-2.5 py-1.5 text-xs font-semibold text-[#8E3524] transition hover:bg-surface focus:outline-none focus:ring-2 focus:ring-jade"
          >
            Dismiss
          </button>
        ) : null}
      </div>
    </div>
  );
};
