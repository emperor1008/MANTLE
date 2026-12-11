import React, { useEffect, useState } from 'react';
import {
  Button,
  ConfirmDialog,
  EmptyState,
  LoadingSkeleton,
  PageHeader,
  SectionHeader,
} from '@/components/ui/DesignSystem';
import type {
  CreateUserRequest,
  EnterpriseRole,
  OperationalReadinessResponse,
  OrganizationSettingsRecord,
  OrganizationSettingsUpdateRequest,
  UserAuditEventRecord,
  UserRecord,
} from '@/lib/types';

interface AdminUsersViewProps {
  currentUser: UserRecord | null;
  users: UserRecord[];
  auditEvents: UserAuditEventRecord[];
  orgSettings: OrganizationSettingsRecord | null;
  readiness: OperationalReadinessResponse | null;
  loading: boolean;
  onRefresh: () => void;
  onCreateUser: (payload: CreateUserRequest) => Promise<void>;
  onChangeRole: (userId: string, role: EnterpriseRole) => Promise<void>;
  onDeactivateUser: (userId: string) => Promise<void>;
  onResetPassword: (userId: string, newPassword: string) => Promise<void>;
  onUpdateSettings: (payload: OrganizationSettingsUpdateRequest) => Promise<void>;
  onValidateReadiness: () => Promise<void>;
}

const ROLES: EnterpriseRole[] = [
  'OWNER',
  'SECURITY_ANALYST',
  'APPROVER',
  'AUDITOR',
];

export const AdminUsersView: React.FC<AdminUsersViewProps> = ({
  currentUser,
  users,
  auditEvents,
  orgSettings,
  readiness,
  loading,
  onRefresh,
  onCreateUser,
  onChangeRole,
  onDeactivateUser,
  onResetPassword,
  onUpdateSettings,
  onValidateReadiness,
}) => {
  const isOwner = currentUser?.role === 'OWNER';

  const [newUsername, setNewUsername] = useState('');
  const [newDisplayName, setNewDisplayName] = useState('');
  const [newRole, setNewRole] = useState<EnterpriseRole>('SECURITY_ANALYST');
  const [newPassword, setNewPassword] = useState('');
  const [creating, setCreating] = useState(false);

  const [resetTargetId, setResetTargetId] = useState<string | null>(null);
  const [resetPasswordValue, setResetPasswordValue] = useState('');
  const [deactivateTarget, setDeactivateTarget] = useState<UserRecord | null>(null);

  const [orgName, setOrgName] = useState(
    orgSettings?.organization_name ?? 'MANTLE Enterprise'
  );
  const [retentionDays, setRetentionDays] = useState(
    String(orgSettings?.evidence_retention_days ?? 365)
  );
  const [savingSettings, setSavingSettings] = useState(false);

  useEffect(() => {
    if (orgSettings) {
      setOrgName(orgSettings.organization_name);
      setRetentionDays(String(orgSettings.evidence_retention_days));
    }
  }, [orgSettings]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newUsername.trim() || !newPassword) {
      return;
    }
    setCreating(true);
    try {
      await onCreateUser({
        username: newUsername.trim(),
        display_name: newDisplayName.trim() || newUsername.trim(),
        role: newRole,
        password: newPassword,
      });
      setNewUsername('');
      setNewDisplayName('');
      setNewPassword('');
    } finally {
      setCreating(false);
    }
  };

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    const parsedDays = Number.parseInt(retentionDays, 10);
    setSavingSettings(true);
    try {
      await onUpdateSettings({
        organization_name: orgName.trim() || 'MANTLE Enterprise',
        evidence_retention_days: Number.isFinite(parsedDays) ? parsedDays : 365,
      });
    } finally {
      setSavingSettings(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        sectionNumber="12"
        scene="admin"
        eyebrow="Administration · Single-Organization Governance"
        iconName="admin"
        title="Enterprise Administration & Audit"
        subtitle="Manage RBAC operators, evidence retention policy, operational readiness checks, and hash-chained operator activity logs."
        actions={
          <Button
            variant="secondary"
            leftIcon="refresh"
            loading={loading}
            onClick={onRefresh}
          >
            {loading ? 'Refreshing...' : 'Refresh Admin Data'}
          </Button>
        }
      />

      {isOwner && (
        <div className="grid grid-cols-1 gap-6 xl:grid-cols-2">
          {/* Create User */}
          <form
            onSubmit={handleCreate}
            className="space-y-4 rounded-2xl border border-border bg-surface p-5 shadow-emerald"
          >
            <SectionHeader
              iconName="plus"
              title="Provision Operator Account"
              subtitle="Create RBAC operator credentials with minimum 12-character password"
            />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <input
                type="text"
                aria-label="New operator username"
                placeholder="Username (e.g. analyst_1)"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                required
                className="rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
              />
              <input
                type="text"
                aria-label="New operator display name"
                placeholder="Display Name"
                value={newDisplayName}
                onChange={(e) => setNewDisplayName(e.target.value)}
                className="rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
              />
              <select
                aria-label="New operator role"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as EnterpriseRole)}
                className="rounded-xl border border-border bg-ivory px-3 py-2 text-xs font-semibold text-evergreen outline-none focus:border-jade focus:bg-surface"
              >
                {ROLES.map((role) => (
                  <option key={role} value={role}>
                    {role}
                  </option>
                ))}
              </select>
              <input
                type="password"
                aria-label="New operator password"
                placeholder="Initial password (min 12 chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                minLength={12}
                className="rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
              />
            </div>
            <Button type="submit" variant="primary" leftIcon="plus" loading={creating}>
              {creating ? 'Creating User...' : 'Create User'}
            </Button>
          </form>

          {/* Organization Settings & Validation */}
          <div className="space-y-4 rounded-2xl border border-border bg-surface p-5 shadow-emerald">
            <SectionHeader
              iconName="shield"
              title="Organization Policy & Validation"
              rightSlot={
                <Button
                  size="sm"
                  variant="secondary"
                  leftIcon="verification"
                  onClick={() => void onValidateReadiness()}
                >
                  Validate Readiness
                </Button>
              }
            />
            <form onSubmit={handleSaveSettings} className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-[11px] font-semibold uppercase text-muted">
                  Organization Name
                </label>
                <input
                  type="text"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
                />
              </div>
              <div>
                <label className="mb-1 block text-[11px] font-semibold uppercase text-muted">
                  Evidence Retention (days)
                </label>
                <input
                  type="number"
                  min={1}
                  max={3650}
                  value={retentionDays}
                  onChange={(e) => setRetentionDays(e.target.value)}
                  className="w-full rounded-xl border border-border bg-ivory px-3 py-2 text-xs text-ink outline-none focus:border-jade focus:bg-surface"
                />
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 sm:col-span-2">
                <span className="text-xs text-muted">
                  Separated approval policy:{' '}
                  <strong className="font-mono text-evergreen">
                    {orgSettings?.require_separated_approval
                      ? 'ENFORCED'
                      : 'OPTIONAL (DEV)'}
                  </strong>
                </span>
                <Button type="submit" variant="primary" loading={savingSettings}>
                  {savingSettings ? 'Saving...' : 'Save Organization Policy'}
                </Button>
              </div>
            </form>
            {readiness && (
              <div className="rounded-xl border border-border bg-ivory/75 p-3 text-xs">
                <p className="font-semibold text-evergreen">
                  Readiness:{' '}
                  <span className="font-mono">{readiness.overall_status}</span> (
                  {readiness.env}) · Active users: {readiness.active_user_count}
                </p>
              </div>
            )}
          </div>
        </div>
      )}

      {/* Users Table */}
      {loading && users.length === 0 ? (
        <LoadingSkeleton variant="table" rows={3} />
      ) : users.length > 0 ? (
        <section className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
          <SectionHeader
            iconName="admin"
            title={`Operators (${users.length})`}
            subtitle="Authenticated operator identities and role assignments"
          />
          <div className="mt-3 overflow-x-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-ivory/75 font-mono text-[11px] uppercase text-muted">
                  <th className="px-3 py-2.5">Operator</th>
                  <th className="px-3 py-2.5">Role</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5">Last Login</th>
                  {isOwner && <th className="px-3 py-2.5 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {users.map((user) => (
                  <tr key={user.user_id} className="transition hover:bg-ivory/50">
                    <td className="px-3 py-3">
                      <p className="font-mono font-semibold text-evergreen">
                        {user.username}
                      </p>
                      <p className="text-[11px] text-muted">{user.display_name}</p>
                    </td>
                    <td className="px-3 py-3">
                      {isOwner ? (
                        <select
                          aria-label={`Role for ${user.username}`}
                          value={user.role}
                          onChange={(e) =>
                            void onChangeRole(
                              user.user_id,
                              e.target.value as EnterpriseRole
                            )
                          }
                          className="rounded-lg border border-border bg-ivory px-2.5 py-1 font-mono text-[11px] font-semibold text-evergreen focus:border-jade focus:outline-none"
                        >
                          {ROLES.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="rounded border border-[#B8E3C6] bg-[#E9F6EF] px-2 py-0.5 font-mono text-[11px] font-semibold text-[#16593C]">
                          {user.role}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-3">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold ${
                          user.is_active
                            ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                            : 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
                        }`}
                      >
                        {user.is_active ? 'ACTIVE' : 'DEACTIVATED'}
                      </span>
                    </td>
                    <td className="px-3 py-3 font-mono text-[11px] text-muted">
                      {user.last_login_at
                        ? new Date(user.last_login_at).toLocaleString()
                        : 'Never'}
                    </td>
                    {isOwner && (
                      <td className="px-3 py-3 text-right">
                        <div className="inline-flex flex-wrap justify-end gap-1.5">
                          <Button
                            size="sm"
                            variant="secondary"
                            onClick={() =>
                              setResetTargetId(
                                resetTargetId === user.user_id ? null : user.user_id
                              )
                            }
                          >
                            Reset Password
                          </Button>
                          {user.is_active && (
                            <Button
                              size="sm"
                              variant="danger"
                              onClick={() => setDeactivateTarget(user)}
                            >
                              Deactivate
                            </Button>
                          )}
                        </div>
                        {resetTargetId === user.user_id && (
                          <div className="mt-2 flex items-center justify-end gap-2">
                            <input
                              type="password"
                              placeholder="New min 12 char password"
                              value={resetPasswordValue}
                              onChange={(e) => setResetPasswordValue(e.target.value)}
                              className="rounded-lg border border-border bg-ivory px-2.5 py-1 text-xs focus:border-jade focus:outline-none"
                            />
                            <Button
                              size="sm"
                              variant="primary"
                              onClick={async () => {
                                if (!resetPasswordValue) return;
                                await onResetPassword(
                                  user.user_id,
                                  resetPasswordValue
                                );
                                setResetPasswordValue('');
                                setResetTargetId(null);
                              }}
                            >
                              Confirm
                            </Button>
                          </div>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}

      {/* Hash-chained User Audit Log */}
      <section className="rounded-2xl border border-border bg-surface p-5 shadow-emerald">
        <SectionHeader
          iconName="fingerprint"
          title={`Attributed Security Audit Log (${auditEvents.length} shown)`}
          subtitle="Tamper-evident operator action trail"
        />
        {auditEvents.length === 0 ? (
          <div className="mt-3">
            <EmptyState
              iconName="fingerprint"
              title="No attributed audit events recorded yet"
              description="Operator login, role changes, and test approvals will populate here automatically."
            />
          </div>
        ) : (
          <div className="mt-3 overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-xs">
              <thead>
                <tr className="border-b border-border bg-ivory/75 font-mono text-[11px] uppercase text-muted">
                  <th className="px-3 py-2.5">Timestamp</th>
                  <th className="px-3 py-2.5">Actor &amp; Role</th>
                  <th className="px-3 py-2.5">Action</th>
                  <th className="px-3 py-2.5">Object</th>
                  <th className="px-3 py-2.5">Outcome</th>
                  <th className="px-3 py-2.5">Event Hash</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {auditEvents.map((ev) => (
                  <tr key={ev.audit_id} className="transition hover:bg-ivory/50">
                    <td className="px-3 py-2.5 font-mono text-[11px] text-muted">
                      {new Date(ev.timestamp).toLocaleString()}
                    </td>
                    <td className="px-3 py-2.5">
                      <span className="font-mono font-semibold text-evergreen">
                        {ev.actor_username ?? 'system'}
                      </span>{' '}
                      <span className="rounded border border-border bg-ivory px-1.5 py-0.5 font-mono text-[10px] text-muted">
                        {ev.actor_role ?? 'SYSTEM'}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-ink">
                      {ev.action}
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11px] text-muted">
                      {ev.object_type}
                      {ev.object_id ? `:${ev.object_id}` : ''}
                    </td>
                    <td className="px-3 py-2.5">
                      <span
                        className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                          ev.outcome === 'SUCCESS'
                            ? 'border-[#B8E3C6] bg-[#E9F6EF] text-[#16593C]'
                            : 'border-[#F0BFB5] bg-[#FCECE8] text-[#8E3524]'
                        }`}
                      >
                        {ev.outcome}
                      </span>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[10px] text-muted">
                      {ev.event_hash.slice(0, 14)}...
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ConfirmDialog
        open={Boolean(deactivateTarget)}
        title="Deactivate Operator Account"
        description={
          deactivateTarget
            ? `Are you sure you want to deactivate "${deactivateTarget.username}"? Existing audit logs remain intact, and active sessions for this user will be invalidated.`
            : ''
        }
        confirmLabel="Deactivate Operator"
        tone="danger"
        onCancel={() => setDeactivateTarget(null)}
        onConfirm={() => {
          if (deactivateTarget) {
            void onDeactivateUser(deactivateTarget.user_id);
          }
          setDeactivateTarget(null);
        }}
      />
    </div>
  );
};
