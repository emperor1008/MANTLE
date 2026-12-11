import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { AdminUsersView } from '@/components/views/AdminUsersView';
import { ApprovalsInboxView } from '@/components/views/ApprovalsInboxView';
import { LoginView } from '@/components/views/LoginView';
import { SettingsView } from '@/components/views/SettingsView';
import type {
  OperationalReadinessResponse,
  OrganizationSettingsRecord,
  TestExecutionPlan,
  UserAuditEventRecord,
  UserRecord,
} from '@/lib/types';

const OWNER_USER: UserRecord = {
  user_id: 'usr_owner',
  username: 'sec_owner',
  display_name: 'Organization Owner',
  role: 'OWNER',
  is_active: true,
  must_change_password: false,
  failed_login_attempts: 0,
  last_login_at: '2026-12-02T12:00:00Z',
  created_at: '2026-12-01T10:00:00Z',
  updated_at: '2026-12-02T12:00:00Z',
};

const ANALYST_USER: UserRecord = {
  ...OWNER_USER,
  user_id: 'usr_analyst',
  username: 'sec_analyst',
  display_name: 'Security Analyst',
  role: 'SECURITY_ANALYST',
};

const APPROVER_USER: UserRecord = {
  ...OWNER_USER,
  user_id: 'usr_approver',
  username: 'sec_approver',
  display_name: 'Security Approver',
  role: 'APPROVER',
};

const SAMPLE_PLAN: TestExecutionPlan = {
  plan_id: 'plan_001',
  research_run_id: 'res_001',
  hypothesis_id: 'hyp_001',
  connection_id: 'conn_001',
  target_server_id: 'local-vendor-insecure',
  target_server_label: 'Local Insecure Vendor Fixture',
  is_insecure_fixture: true,
  target_tool_names: ['execute_payment'],
  attack_template_id: 'ATK-01',
  execution_backend: 'mcp_stdio',
  target_state_type: 'payment_ledger',
  argument_fixture_digest: 'sha256:abc',
  required_permissions: ['PAYMENTS_WRITE'],
  test_scope: 'Bounded payment authorization verification',
  hypothesis_summary: 'Verify payment gateway blocks unmandated transfer',
  side_effect_profile: 'MUTATING_MOCK',
  expected_behavior: 'Blocked with audit log',
  expected_mock_side_effect: 'Mock ledger unchanged',
  verification_method: 'Independent payment ledger delta check',
  risk_description: 'Simulated unauthorized payment',
  required_human_approval: true,
  status: 'AWAITING_APPROVAL',
  created_at: '2026-12-02T12:05:00Z',
  expires_at: '2026-12-02T13:05:00Z',
  plan_digest: 'digest_plan_001_abcdef123456',
  created_by_user_id: 'usr_analyst',
  created_by_username: 'sec_analyst',
};

describe('Phase 2.10 Enterprise UI Components', () => {
  test('LoginView validates fields and submits credentials without prefilled defaults', async () => {
    const onLogin = jest.fn().mockResolvedValue(undefined);
    render(<LoginView onLogin={onLogin} submitting={false} errorMsg={null} environment="production" />);

    const userInput = screen.getByLabelText('Username') as HTMLInputElement;
    const passInput = screen.getByLabelText('Password') as HTMLInputElement;
    expect(userInput.value).toBe('');
    expect(passInput.value).toBe('');

    fireEvent.click(screen.getByRole('button', { name: /Sign In to MANTLE/i }));
    expect(await screen.findByText('Username is required.')).toBeInTheDocument();
    expect(onLogin).not.toHaveBeenCalled();

    fireEvent.change(userInput, { target: { value: 'sec_owner' } });
    fireEvent.change(passInput, { target: { value: 'StrongPass#2026' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign In to MANTLE/i }));

    await waitFor(() => expect(onLogin).toHaveBeenCalledWith('sec_owner', 'StrongPass#2026'));
  });

  test('ApprovalsInboxView allows APPROVER approve/reject and puts ANALYST in read-only queue', async () => {
    const onApprove = jest.fn().mockResolvedValue(undefined);
    const onReject = jest.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <ApprovalsInboxView
        pendingPlans={[SAMPLE_PLAN]}
        loading={false}
        currentUser={ANALYST_USER}
        authRequired={true}
        latestGrant={null}
        actioningPlanId={null}
        onRefresh={jest.fn()}
        onApprovePlan={onApprove}
        onRejectPlan={onReject}
      />
    );

    expect(screen.getByText(/Read-Only Approval Queue/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Approve Plan/i })).not.toBeInTheDocument();

    rerender(
      <ApprovalsInboxView
        pendingPlans={[SAMPLE_PLAN]}
        loading={false}
        currentUser={APPROVER_USER}
        authRequired={true}
        latestGrant={null}
        actioningPlanId={null}
        onRefresh={jest.fn()}
        onApprovePlan={onApprove}
        onRejectPlan={onReject}
      />
    );

    fireEvent.click(screen.getByRole('button', { name: /Approve Plan/i }));
    await waitFor(() =>
      expect(onApprove).toHaveBeenCalledWith(
        'plan_001',
        'Reviewed bounded scope, target server, and safety limits'
      )
    );

    fireEvent.click(screen.getByRole('button', { name: /Reject/i }));
    await waitFor(() => expect(onReject).toHaveBeenCalled());
  });

  test('AdminUsersView renders Owner controls, operators, audit log, and readiness summary', async () => {
    const onCreateUser = jest.fn().mockResolvedValue(undefined);
    const orgSettings: OrganizationSettingsRecord = {
      org_id: 'default',
      organization_name: 'MANTLE Enterprise',
      require_separated_approval: true,
      evidence_retention_days: 365,
      updated_at: '2026-12-02T12:00:00Z',
    };
    const audit: UserAuditEventRecord[] = [
      {
        audit_id: 'aud_001',
        actor_username: 'sec_analyst',
        actor_role: 'SECURITY_ANALYST',
        action: 'REDTEAM_RUN_EXECUTED',
        object_type: 'redteam_run',
        object_id: 'rt_1',
        outcome: 'SUCCESS',
        timestamp: '2026-12-02T12:10:00Z',
        metadata: {},
        previous_event_hash: '0'.repeat(64),
        event_hash: 'f'.repeat(64),
      },
    ];
    const readiness: OperationalReadinessResponse = {
      product_version: '1.0.0-rc.1',
      release_stage: 'RELEASE_CANDIDATE',
      overall_status: 'READY',
      env: 'production',
      auth_required: true,
      separated_approval_enforced: true,
      deployment_https: false,
      owner_bootstrapped: true,
      active_user_count: 3,
      checks: [
        { name: 'database', status: 'READY', detail: 'SQLite schema v4 online' },
      ],
    };

    render(
      <AdminUsersView
        currentUser={OWNER_USER}
        users={[OWNER_USER, ANALYST_USER]}
        auditEvents={audit}
        orgSettings={orgSettings}
        readiness={readiness}
        loading={false}
        onRefresh={jest.fn()}
        onCreateUser={onCreateUser}
        onChangeRole={jest.fn().mockResolvedValue(undefined)}
        onDeactivateUser={jest.fn().mockResolvedValue(undefined)}
        onResetPassword={jest.fn().mockResolvedValue(undefined)}
        onUpdateSettings={jest.fn().mockResolvedValue(undefined)}
        onValidateReadiness={jest.fn().mockResolvedValue(undefined)}
      />
    );

    expect(screen.getByText('Operators (2)')).toBeInTheDocument();
    expect(screen.getByText('REDTEAM_RUN_EXECUTED')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('New operator username'), {
      target: { value: 'auditor_1' },
    });
    fireEvent.change(screen.getByLabelText('New operator password'), {
      target: { value: 'AuditorStrong!2026' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Create User' }));

    await waitFor(() =>
      expect(onCreateUser).toHaveBeenCalledWith({
        username: 'auditor_1',
        display_name: 'auditor_1',
        role: 'SECURITY_ANALYST',
        password: 'AuditorStrong!2026',
      })
    );

    render(
      <SettingsView
        apiHealthy={true}
        operationalReadiness={readiness}
        onRefreshHealth={jest.fn()}
      />
    );
    expect(screen.getByText('Enterprise Operational Readiness')).toBeInTheDocument();
    expect(screen.getByText('1.0.0-rc.1')).toBeInTheDocument();
    expect(screen.getByText('SQLite schema v4 online')).toBeInTheDocument();
  });
});
