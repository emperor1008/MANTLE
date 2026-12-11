import React from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';

interface ErrorBoundaryState {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<
  { children: React.ReactNode },
  ErrorBoundaryState
> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return {
      hasError: true,
      message: error.message || 'An unexpected UI error occurred.',
    };
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="flex min-h-screen items-center justify-center bg-ivory p-6 text-ink">
          <div className="w-full max-w-xl rounded-3xl border border-[#F0BFB5] bg-surface p-7 shadow-emerald-lg">
            <div className="flex items-center gap-3.5">
              <ShieldEmblem size="md" />
              <div>
                <p className="font-mono text-[11px] font-bold uppercase tracking-wider text-[#8E3524]">
                  MANTLE UI Recovery Boundary
                </p>
                <h1 className="text-lg font-bold text-evergreen">
                  Interface State Interrupted
                </h1>
              </div>
            </div>
            <div className="mt-4 flex items-start gap-2.5 rounded-xl border border-[#F0BFB5] bg-[#FCECE8] p-3.5 text-xs text-[#8E3524]">
              <MantleIcon name="warning" size={16} className="mt-0.5 shrink-0" />
              <p className="leading-relaxed">{this.state.message}</p>
            </div>
            <button
              type="button"
              onClick={() => this.setState({ hasError: false, message: '' })}
              className="mt-5 inline-flex items-center gap-1.5 rounded-xl bg-evergreen px-4 py-2 text-xs font-semibold text-surface transition hover:bg-forest focus:outline-none focus:ring-2 focus:ring-jade"
            >
              <MantleIcon name="refresh" size={14} className="text-mint" />
              <span>Reset View</span>
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
