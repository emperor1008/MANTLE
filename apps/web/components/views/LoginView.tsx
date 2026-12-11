import React, { useState } from 'react';
import { MantleIcon } from '@/components/icons/MantleIcon';
import { PixelFortressBackdrop } from '@/components/pixel/PixelSecurityWorld';
import { Button } from '@/components/ui/DesignSystem';
import { ErrorBanner } from '@/components/ui/ErrorBanner';
import { ShieldEmblem } from '@/components/ui/ShieldEmblem';

interface LoginViewProps {
  onLogin: (username: string, password: string) => Promise<void>;
  submitting: boolean;
  errorMsg: string | null;
  environment?: 'development' | 'production' | string;
}

export const LoginView: React.FC<LoginViewProps> = ({
  onLogin,
  submitting,
  errorMsg,
  environment = 'production',
}) => {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [localError, setLocalError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!username.trim()) {
      setLocalError('Username is required.');
      return;
    }
    if (!password) {
      setLocalError('Password is required.');
      return;
    }
    setLocalError(null);
    await onLogin(username.trim(), password);
  };

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-hidden bg-forest px-4 py-12 text-ink">
      <PixelFortressBackdrop variant="closing" />
      <div className="relative z-10 w-full max-w-md rounded-3xl border-2 border-mint/45 bg-surface p-7 shadow-mantle-jade">
        <div className="mb-6 flex items-center gap-3.5">
          <ShieldEmblem size="lg" animated />
          <div>
            <p className="font-mono text-xs font-bold tracking-[0.18em] text-evergreen">
              MANTLE ENTERPRISE
            </p>
            <p className="mt-0.5 text-xs text-muted">
              Self-Hosted Agentic AI Security Runtime ·{' '}
              <span className="font-mono font-semibold uppercase text-jade">
                {environment}
              </span>
            </p>
          </div>
        </div>

        <div className="mb-5 rounded-xl border border-[#B8E3C6] bg-[#EAF0E8] px-4 py-3 text-xs text-ink">
          <div className="flex items-center gap-2 font-semibold text-evergreen">
            <MantleIcon name="verification" size={16} className="text-jade" />
            <span>Authenticated Operator Sign-In</span>
          </div>
          <p className="mt-1 leading-relaxed text-muted">
            Sessions use HttpOnly cookies with CSRF protection. Provision initial
            administrators with <span className="font-mono text-evergreen">bootstrap_admin</span>.
          </p>
        </div>

        {(localError || errorMsg) && (
          <div className="mb-4">
            <ErrorBanner message={localError ?? errorMsg ?? 'Authentication failed.'} />
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label
              htmlFor="mantle-login-username"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-muted"
            >
              Username
            </label>
            <input
              id="mantle-login-username"
              name="username"
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              disabled={submitting}
              placeholder="operator"
              className="w-full rounded-xl border border-border bg-ivory px-3.5 py-2.5 text-sm text-ink outline-none transition focus:border-jade focus:bg-surface"
            />
          </div>

          <div>
            <label
              htmlFor="mantle-login-password"
              className="mb-1.5 block text-xs font-semibold uppercase tracking-wide text-muted"
            >
              Password
            </label>
            <input
              id="mantle-login-password"
              name="password"
              type="password"
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={submitting}
              placeholder="••••••••••••"
              className="w-full rounded-xl border border-border bg-ivory px-3.5 py-2.5 text-sm text-ink outline-none transition focus:border-jade focus:bg-surface"
            />
          </div>

          <Button
            type="submit"
            variant="primary"
            leftIcon="lock"
            loading={submitting}
            className="w-full py-2.5 text-sm"
          >
            {submitting ? 'Signing In...' : 'Sign In to MANTLE'}
          </Button>
        </form>

        <div className="mt-5 flex items-start gap-2 border-t border-border pt-4 text-[11px] text-muted">
          <MantleIcon name="shield" size={15} className="mt-0.5 shrink-0 text-jade" />
          <span>
            Role-based access controls enforce separated human approval before any
            controlled MCP tool execution.
          </span>
        </div>
      </div>
    </div>
  );
};
