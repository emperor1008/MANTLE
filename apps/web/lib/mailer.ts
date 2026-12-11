import nodemailer from 'nodemailer';

export type EmailKind =
  | 'verification'
  | 'password-reset'
  | 'organization-invite';

export interface OutboundEmailMessage {
  id: string;
  kind: EmailKind;
  to: string;
  subject: string;
  text: string;
  html: string;
  actionUrl?: string;
  sentAt: string;
}

export class EmailDeliveryError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'EmailDeliveryError';
    this.code = code;
  }
}

type MailProviderMode = 'smtp' | 'memory' | 'unconfigured';

declare global {
  // Preserve captured emails across Next.js HMR reloads in non-production test/dev mode.
  var __mantleCapturedEmails: OutboundEmailMessage[] | undefined;
}

function getMemoryOutbox(): OutboundEmailMessage[] {
  if (!globalThis.__mantleCapturedEmails) {
    globalThis.__mantleCapturedEmails = [];
  }
  return globalThis.__mantleCapturedEmails;
}

export function resolveEmailProviderMode(): MailProviderMode {
  const explicit = (process.env.EMAIL_PROVIDER || '').trim().toLowerCase();
  const isProd =
    process.env.MANTLE_ENV === 'production' ||
    process.env.NODE_ENV === 'production';

  if (explicit === 'memory') {
    if (isProd) {
      return 'unconfigured';
    }
    return 'memory';
  }
  if (explicit === 'smtp') {
    return 'smtp';
  }
  if ((process.env.SMTP_HOST || '').trim()) {
    return 'smtp';
  }
  if (!isProd && process.env.JEST_WORKER_ID) {
    return 'memory';
  }
  return 'unconfigured';
}

export function getCapturedEmails(): OutboundEmailMessage[] {
  if (resolveEmailProviderMode() !== 'memory') {
    return [];
  }
  return [...getMemoryOutbox()];
}

export function clearCapturedEmails(): void {
  if (globalThis.__mantleCapturedEmails) {
    globalThis.__mantleCapturedEmails.length = 0;
  }
}

async function deliverEmail(input: {
  kind: EmailKind;
  to: string;
  subject: string;
  text: string;
  html: string;
  actionUrl?: string;
}): Promise<void> {
  const mode = resolveEmailProviderMode();

  if (mode === 'unconfigured') {
    throw new EmailDeliveryError(
      'EMAIL_PROVIDER_UNCONFIGURED',
      'Email delivery provider is not configured (set EMAIL_PROVIDER=smtp with SMTP_HOST/EMAIL_FROM, or EMAIL_PROVIDER=memory in non-production dev/test).'
    );
  }

  if (mode === 'memory') {
    const record: OutboundEmailMessage = {
      id: `mail_${Date.now()}_${Math.random().toString(36).slice(2, 10)}`,
      kind: input.kind,
      to: input.to,
      subject: input.subject,
      text: input.text,
      html: input.html,
      actionUrl: input.actionUrl,
      sentAt: new Date().toISOString(),
    };
    const outbox = getMemoryOutbox();
    outbox.unshift(record);
    if (outbox.length > 50) {
      outbox.length = 50;
    }
    return;
  }

  const host = (process.env.SMTP_HOST || '').trim();
  const from = (process.env.EMAIL_FROM || process.env.SMTP_FROM || '').trim();
  if (!host || !from) {
    throw new EmailDeliveryError(
      'SMTP_CONFIG_INCOMPLETE',
      'SMTP email delivery requires SMTP_HOST and EMAIL_FROM.'
    );
  }

  const port = Number(process.env.SMTP_PORT || '587');
  const secure =
    String(process.env.SMTP_SECURE || '').toLowerCase() === 'true' ||
    port === 465;
  const user = (process.env.SMTP_USER || '').trim();
  const pass = (process.env.SMTP_PASSWORD || '').trim();

  const transporter = nodemailer.createTransport({
    host,
    port,
    secure,
    auth: user ? { user, pass } : undefined,
  });

  await transporter.sendMail({
    from,
    to: input.to,
    subject: input.subject,
    text: input.text,
    html: input.html,
  });
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export async function sendVerificationEmailMessage(params: {
  email: string;
  name?: string | null;
  url: string;
}): Promise<void> {
  const recipientName = escapeHtml(params.name || 'Security Operator');
  const safeUrl = escapeHtml(params.url);
  await deliverEmail({
    kind: 'verification',
    to: params.email,
    subject: 'Verify your MANTLE account email',
    actionUrl: params.url,
    text: `Hello ${params.name || 'Security Operator'},\n\nVerify your MANTLE email address using this link:\n${params.url}\n\nIf you did not create a MANTLE account, you can ignore this message.`,
    html: `<p>Hello ${recipientName},</p><p>Verify your MANTLE account email address by opening the link below:</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
  });
}

export async function sendPasswordResetEmailMessage(params: {
  email: string;
  name?: string | null;
  url: string;
}): Promise<void> {
  const recipientName = escapeHtml(params.name || 'Security Operator');
  const safeUrl = escapeHtml(params.url);
  await deliverEmail({
    kind: 'password-reset',
    to: params.email,
    subject: 'Reset your MANTLE password',
    actionUrl: params.url,
    text: `Hello ${params.name || 'Security Operator'},\n\nUse this single-use link to reset your MANTLE password:\n${params.url}\n\nIf you did not request a password reset, ignore this message.`,
    html: `<p>Hello ${recipientName},</p><p>Use the single-use link below to reset your MANTLE password:</p><p><a href="${safeUrl}">${safeUrl}</a></p>`,
  });
}

export async function sendOrganizationInviteEmailMessage(params: {
  email: string;
  organizationName: string;
  inviterName: string;
  role: string;
  inviteUrl: string;
}): Promise<void> {
  const orgSafe = escapeHtml(params.organizationName);
  const inviterSafe = escapeHtml(params.inviterName);
  const roleSafe = escapeHtml(params.role);
  const safeUrl = escapeHtml(params.inviteUrl);
  await deliverEmail({
    kind: 'organization-invite',
    to: params.email,
    subject: `Invitation to join ${params.organizationName} on MANTLE`,
    actionUrl: params.inviteUrl,
    text: `${params.inviterName} invited you to join ${params.organizationName} on MANTLE as ${params.role}.\n\nAccept invitation:\n${params.inviteUrl}`,
    html: `<p><strong>${inviterSafe}</strong> invited you to join <strong>${orgSafe}</strong> on MANTLE with role <code>${roleSafe}</code>.</p><p><a href="${safeUrl}">Accept invitation</a></p>`,
  });
}
