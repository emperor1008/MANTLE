import { createAccessControl } from 'better-auth/plugins/access';
import { defaultStatements } from 'better-auth/plugins/organization/access';

export const MANTLE_ORG_ROLES = [
  'OWNER',
  'ADMIN',
  'SECURITY_ENGINEER',
  'APPROVER',
  'AUDITOR',
  'VIEWER',
] as const;

export type MantleOrgRole = (typeof MANTLE_ORG_ROLES)[number];

export const mantleStatements = {
  ...defaultStatements,
  workspace: ['read', 'configure'],
  investigation: ['read', 'create', 'execute', 'cancel'],
  redteam: ['read', 'execute'],
  findings: ['read', 'triage'],
  approvals: ['read', 'decide'],
  evidence: ['read', 'export', 'verify'],
  credentials: ['read', 'manage', 'revoke'],
  security_config: ['read', 'manage'],
} as const;

export const mantleAc = createAccessControl(mantleStatements);

export const mantleRoles = {
  OWNER: mantleAc.newRole({
    organization: ['update', 'delete'],
    member: ['create', 'update', 'delete'],
    invitation: ['create', 'cancel'],
    team: ['create', 'update', 'delete'],
    ac: ['create', 'read', 'update', 'delete'],
    workspace: ['read', 'configure'],
    investigation: ['read', 'create', 'execute', 'cancel'],
    redteam: ['read', 'execute'],
    findings: ['read', 'triage'],
    approvals: ['read', 'decide'],
    evidence: ['read', 'export', 'verify'],
    credentials: ['read', 'manage', 'revoke'],
    security_config: ['read', 'manage'],
  }),
  ADMIN: mantleAc.newRole({
    organization: ['update'],
    member: ['create', 'update', 'delete'],
    invitation: ['create', 'cancel'],
    team: ['create', 'update', 'delete'],
    ac: ['read'],
    workspace: ['read', 'configure'],
    investigation: ['read', 'create', 'execute', 'cancel'],
    redteam: ['read', 'execute'],
    findings: ['read', 'triage'],
    approvals: ['read'],
    evidence: ['read', 'export', 'verify'],
    credentials: ['read', 'manage', 'revoke'],
    security_config: ['read', 'manage'],
  }),
  SECURITY_ENGINEER: mantleAc.newRole({
    workspace: ['read'],
    investigation: ['read', 'create', 'execute', 'cancel'],
    redteam: ['read', 'execute'],
    findings: ['read', 'triage'],
    approvals: ['read'],
    evidence: ['read', 'export', 'verify'],
    credentials: ['read'],
    security_config: ['read'],
  }),
  APPROVER: mantleAc.newRole({
    workspace: ['read'],
    investigation: ['read'],
    redteam: ['read'],
    findings: ['read'],
    approvals: ['read', 'decide'],
    evidence: ['read', 'verify'],
    credentials: ['read'],
    security_config: ['read'],
  }),
  AUDITOR: mantleAc.newRole({
    workspace: ['read'],
    investigation: ['read'],
    redteam: ['read'],
    findings: ['read'],
    approvals: ['read'],
    evidence: ['read', 'export', 'verify'],
    credentials: ['read'],
    security_config: ['read'],
  }),
  VIEWER: mantleAc.newRole({
    workspace: ['read'],
    investigation: ['read'],
    redteam: ['read'],
    findings: ['read'],
    approvals: ['read'],
    evidence: ['read'],
  }),
};

export const ROLE_LABELS: Record<MantleOrgRole, string> = {
  OWNER: 'Owner',
  ADMIN: 'Admin',
  SECURITY_ENGINEER: 'Security Engineer',
  APPROVER: 'Approver',
  AUDITOR: 'Auditor',
  VIEWER: 'Viewer',
};
