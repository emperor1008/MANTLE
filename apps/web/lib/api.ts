import type {
  AgentCredentialTrustSummary,
  ApprovalGrantResponse,
  AssessmentProjectCreateRequest,
  AssessmentProjectDetailResponse,
  AssessmentProjectRecord,
  AssessmentProjectUpdateRequest,
  AttackScenario,
  AttestationAnchorResult,
  AttestationLookupResponse,
  AttestationVerificationResponse,
  CompatibilityMatrixEntry,
  ConsolidatedAssessmentReport,
  CreateUserRequest,
  ExportedExecutionEvidenceBundle,
  ExportedSecurityReport,
  ExternalMCPServerInfo,
  HealthResponse,
  HypothesisExecutionResult,
  KnowledgeSearchResponse,
  LoginRequest,
  MCPDiscoveryResult,
  OperationalReadinessResponse,
  OrganizationRecord,
  OrganizationSettingsRecord,
  OrganizationSettingsUpdateRequest,
  PaginatedAssessmentProjectsResponse,
  PaginatedAuditEventsResponse,
  PaginatedFindingsResponse,
  PaginatedResearchRunsResponse,
  PaginatedRunsResponse,
  PaginatedUsersResponse,
  PlanApprovalRequest,
  PlanExecuteRequest,
  PlanRejectRequest,
  ProjectCoverageResponse,
  ProjectFindingsResponse,
  ProjectResearchRequest,
  RedTeamRun,
  RedTeamRunDetailResponse,
  RedTeamRunRequest,
  RegisteredMCPTargetSummary,
  RegressionRerunResult,
  RegressionTestCreateRequest,
  RegressionTestDefinition,
  ReplayRequest,
  ReplayRunResponse,
  ResearchHealthStatus,
  ResearchRegressionDefinition,
  ResearchRegressionRerunResult,
  ResearchRunRequest,
  ResetPasswordRequest,
  RunEvidenceResponse,
  SecurityCoverageResponse,
  SecurityResearchReport,
  SessionStatusResponse,
  TargetValidationResult,
  TestExecutionPlan,
  TrueForgeRuntimeStatus,
  UpdateUserRequest,
  UserRecord,
  Web3StatusSummary,
} from './types';

export class ApiError extends Error {
  status: number;
  code: string;

  constructor(message: string, status: number, code = 'API_ERROR') {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

type TokenProvider = () => Promise<string | null>;
type OrgIdProvider = () => string | null;

let tokenProvider: TokenProvider | null = null;
let orgIdProvider: OrgIdProvider | null = null;

export function setApiAuthContext(options: {
  getAccessToken: TokenProvider | null;
  getOrganizationId: OrgIdProvider | null;
}): void {
  tokenProvider = options.getAccessToken;
  orgIdProvider = options.getOrganizationId;
}

function getBaseUrl(): string {
  const configured = process.env.NEXT_PUBLIC_API_BASE_URL;
  if (!configured) {
    return '';
  }
  return configured.replace(/\/+$/, '');
}

function isRecord(val: unknown): val is Record<string, unknown> {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

let unauthorizedHandler: (() => void) | null = null;

export function registerUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

function readCsrfCookie(): string | null {
  if (typeof document === 'undefined' || !document.cookie) {
    return null;
  }
  const entries = document.cookie.split(';');
  for (const entry of entries) {
    const trimmed = entry.trim();
    if (trimmed.startsWith('mantle_csrf=')) {
      const value = trimmed.slice('mantle_csrf='.length).trim();
      return value ? decodeURIComponent(value) : null;
    }
  }
  return null;
}

const UNSAFE_HTTP_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

function formatBackendDetail(parsed: unknown, status: number): string {
  if (!isRecord(parsed) || !('detail' in parsed)) {
    return `Request failed with HTTP ${status}.`;
  }
  const detail = parsed.detail;
  if (typeof detail === 'string' && detail.trim()) {
    return detail;
  }
  if (Array.isArray(detail)) {
    const messages = detail
      .map((entry) =>
        isRecord(entry) && typeof entry.msg === 'string' ? entry.msg : ''
      )
      .filter(Boolean);
    if (messages.length > 0) {
      return messages.join('; ');
    }
  }
  return `Request failed with HTTP ${status}.`;
}

function validateOrThrow<T>(
  data: unknown,
  guard: (val: unknown) => val is T,
  status: number
): T {
  if (!guard(data)) {
    throw new ApiError(
      'Backend returned an unexpected response structure.',
      status,
      'INVALID_SCHEMA'
    );
  }
  return data;
}

async function requestJson<T>(
  path: string,
  options: RequestInit = {},
  timeoutMs = 15000,
  guard?: (val: unknown) => val is T
): Promise<T> {
  const controller = new AbortController();
  const externalSignal = options.signal;
  let timedOut = false;

  const onAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onAbort, { once: true });
    }
  }

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!headers.has('Authorization') && tokenProvider) {
    try {
      const token = await tokenProvider();
      if (token) {
        headers.set('Authorization', `Bearer ${token}`);
      }
    } catch {
      // Let upstream reject cleanly with 401 when token acquisition fails.
    }
  }
  if (!headers.has('X-MANTLE-ORG-ID') && orgIdProvider) {
    const orgId = orgIdProvider();
    if (orgId) {
      headers.set('X-MANTLE-ORG-ID', orgId);
    }
  }
  const method = (options.method ?? 'GET').toUpperCase();
  if (UNSAFE_HTTP_METHODS.has(method) && !headers.has('X-MANTLE-CSRF')) {
    const csrfToken = readCsrfCookie();
    if (csrfToken) {
      headers.set('X-MANTLE-CSRF', csrfToken);
    }
  }

  try {
    const response = await fetch(`${getBaseUrl()}${path}`, {
      ...options,
      headers,
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });

    const text = await response.text();
    let parsed: unknown = null;
    if (text) {
      try {
        parsed = JSON.parse(text);
      } catch {
        if (!response.ok) {
          throw new ApiError(
            `Backend returned an invalid response (HTTP ${response.status}).`,
            response.status,
            'INVALID_RESPONSE'
          );
        }
        throw new ApiError(
          'Backend returned malformed JSON.',
          response.status,
          'INVALID_JSON'
        );
      }
    }

    if (!response.ok) {
      if (
        response.status === 401 &&
        unauthorizedHandler &&
        !path.startsWith('/api/auth/login') &&
        !path.startsWith('/api/auth/session')
      ) {
        unauthorizedHandler();
      }
      throw new ApiError(
        formatBackendDetail(parsed, response.status),
        response.status,
        'HTTP_ERROR'
      );
    }

    if (parsed === null || typeof parsed !== 'object') {
      throw new ApiError(
        'Unexpected empty response from backend.',
        response.status,
        'EMPTY_RESPONSE'
      );
    }

    if (guard) {
      return validateOrThrow(parsed, guard, response.status);
    }

    return parsed as T;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    const isAbortError =
      typeof err === 'object' &&
      err !== null &&
      'name' in err &&
      (err as { name?: unknown }).name === 'AbortError';
    if (isAbortError) {
      if (timedOut) {
        throw new ApiError(
          'Request timed out waiting for the local MANTLE API.',
          0,
          'TIMEOUT'
        );
      }
      throw new ApiError('Request cancelled.', 0, 'ABORTED');
    }
    throw new ApiError(
      'Network interruption or backend unavailable while communicating with the local MANTLE API.',
      0,
      'NETWORK_UNAVAILABLE'
    );
  } finally {
    clearTimeout(timer);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onAbort);
    }
  }
}

const isHealth = (v: unknown): v is HealthResponse =>
  isRecord(v) && typeof v.status === 'string';

const isScenarioList = (v: unknown): v is AttackScenario[] =>
  Array.isArray(v) &&
  v.every((item) => isRecord(item) && typeof item.attack_id === 'string');

const isRunsPage = (v: unknown): v is PaginatedRunsResponse =>
  isRecord(v) &&
  typeof v.total === 'number' &&
  typeof v.limit === 'number' &&
  typeof v.offset === 'number' &&
  Array.isArray(v.items);

const isRedTeamRun = (v: unknown): v is RedTeamRun =>
  isRecord(v) &&
  typeof v.run_id === 'string' &&
  typeof v.status === 'string' &&
  Array.isArray(v.results) &&
  isRecord(v.metrics);

const isRunDetail = (v: unknown): v is RedTeamRunDetailResponse =>
  isRecord(v) && isRedTeamRun(v.run) && isRecord(v.report);

const isRunEvidence = (v: unknown): v is RunEvidenceResponse =>
  isRecord(v) &&
  typeof v.run_id === 'string' &&
  typeof v.all_chains_valid === 'boolean' &&
  isRecord(v.integrity_reports) &&
  Array.isArray(v.evidence_records);

const isExportedReport = (v: unknown): v is ExportedSecurityReport =>
  isRecord(v) &&
  typeof v.run_id === 'string' &&
  typeof v.report_digest_valid === 'boolean' &&
  isRecord(v.report) &&
  isRecord(v.evidence_integrity);

const isReplayResponse = (v: unknown): v is ReplayRunResponse =>
  isRecord(v) &&
  v.is_replay === true &&
  typeof v.original_run_id === 'string' &&
  isRedTeamRun(v.replay_run) &&
  Array.isArray(v.comparisons);

const isRegressionDef = (v: unknown): v is RegressionTestDefinition =>
  isRecord(v) &&
  typeof v.regression_id === 'string' &&
  typeof v.attack_id === 'string' &&
  typeof v.source_run_id === 'string';

const isRegressionList = (v: unknown): v is RegressionTestDefinition[] =>
  Array.isArray(v) && v.every(isRegressionDef);

const isRegressionRerun = (v: unknown): v is RegressionRerunResult =>
  isRecord(v) &&
  typeof v.regression_id === 'string' &&
  typeof v.replay_run_id === 'string' &&
  typeof v.vulnerability_returned === 'boolean';

const isMcpDiscovery = (v: unknown): v is MCPDiscoveryResult =>
  isRecord(v) &&
  typeof v.connection_id === 'string' &&
  typeof v.server_id === 'string' &&
  Array.isArray(v.discovered_tools);

const isMcpDiscoveryList = (v: unknown): v is MCPDiscoveryResult[] =>
  Array.isArray(v) && v.every(isMcpDiscovery);

const isExternalMcpServerList = (v: unknown): v is ExternalMCPServerInfo[] =>
  Array.isArray(v) &&
  v.every(
    (item) =>
      isRecord(item) &&
      typeof item.server_id === 'string' &&
      typeof item.package_name === 'string' &&
      typeof item.package_version === 'string'
  );

const isResearchHealth = (v: unknown): v is ResearchHealthStatus =>
  isRecord(v) &&
  typeof v.ready_for_live_ai === 'boolean' &&
  typeof v.ai_provider === 'string' &&
  typeof v.knowledge_entry_count === 'number';

const isKnowledgeSearch = (v: unknown): v is KnowledgeSearchResponse =>
  isRecord(v) &&
  typeof v.total_entries === 'number' &&
  Array.isArray(v.items);

const isResearchReport = (v: unknown): v is SecurityResearchReport =>
  isRecord(v) &&
  typeof v.run_id === 'string' &&
  typeof v.report_digest === 'string' &&
  Array.isArray(v.hypotheses);

const isPaginatedResearchRuns = (v: unknown): v is PaginatedResearchRunsResponse =>
  isRecord(v) &&
  typeof v.total === 'number' &&
  Array.isArray(v.items);

const isMcpTargetSummary = (v: unknown): v is RegisteredMCPTargetSummary =>
  isRecord(v) &&
  typeof v.target_id === 'string' &&
  typeof v.display_name === 'string' &&
  typeof v.server_kind === 'string' &&
  typeof v.validation_status === 'string' &&
  typeof v.compatibility_status === 'string';

const isMcpTargetList = (v: unknown): v is RegisteredMCPTargetSummary[] =>
  Array.isArray(v) && v.every(isMcpTargetSummary);

const isTargetValidationResult = (v: unknown): v is TargetValidationResult =>
  isRecord(v) &&
  typeof v.target_id === 'string' &&
  typeof v.valid === 'boolean' &&
  typeof v.status === 'string';

const isAssessmentProjectRecord = (v: unknown): v is AssessmentProjectRecord =>
  isRecord(v) &&
  typeof v.project_id === 'string' &&
  typeof v.project_name === 'string' &&
  typeof v.target_id === 'string' &&
  isRecord(v.scope_profile);

const isAssessmentProjectDetail = (v: unknown): v is AssessmentProjectDetailResponse =>
  isRecord(v) && isAssessmentProjectRecord(v.project);

const isPaginatedAssessmentProjects = (v: unknown): v is PaginatedAssessmentProjectsResponse =>
  isRecord(v) &&
  typeof v.total === 'number' &&
  Array.isArray(v.items) &&
  v.items.every(isAssessmentProjectRecord);

const isProjectCoverage = (v: unknown): v is ProjectCoverageResponse =>
  isRecord(v) &&
  typeof v.project_id === 'string' &&
  typeof v.target_id === 'string' &&
  Array.isArray(v.rows);

const isProjectFindings = (v: unknown): v is ProjectFindingsResponse =>
  isRecord(v) && typeof v.project_id === 'string' && Array.isArray(v.items);

const isConsolidatedReport = (v: unknown): v is ConsolidatedAssessmentReport =>
  isRecord(v) &&
  typeof v.project_id === 'string' &&
  typeof v.report_digest === 'string' &&
  Array.isArray(v.confirmed_vulnerabilities);

const isCompatibilityList = (v: unknown): v is CompatibilityMatrixEntry[] =>
  Array.isArray(v) &&
  v.every((item) => isRecord(item) && typeof item.template_id === 'string');

const isExecutionPlan = (v: unknown): v is TestExecutionPlan =>
  isRecord(v) &&
  typeof v.plan_id === 'string' &&
  typeof v.plan_digest === 'string' &&
  typeof v.attack_template_id === 'string';

const isExecutionPlanList = (v: unknown): v is TestExecutionPlan[] =>
  Array.isArray(v) && v.every(isExecutionPlan);

const isApprovalGrant = (v: unknown): v is ApprovalGrantResponse =>
  isRecord(v) &&
  typeof v.approval_id === 'string' &&
  typeof v.approval_nonce === 'string' &&
  typeof v.plan_id === 'string';

const isHypothesisExecution = (v: unknown): v is HypothesisExecutionResult =>
  isRecord(v) &&
  typeof v.execution_id === 'string' &&
  typeof v.finding_classification === 'string' &&
  typeof v.result_digest === 'string';

const isPaginatedFindings = (v: unknown): v is PaginatedFindingsResponse =>
  isRecord(v) &&
  typeof v.total === 'number' &&
  Array.isArray(v.items);

const isResearchRegression = (v: unknown): v is ResearchRegressionDefinition =>
  isRecord(v) &&
  typeof v.regression_id === 'string' &&
  typeof v.finding_id === 'string';

const isResearchRegressionList = (v: unknown): v is ResearchRegressionDefinition[] =>
  Array.isArray(v) && v.every(isResearchRegression);

const isResearchRegressionRerun = (v: unknown): v is ResearchRegressionRerunResult =>
  isRecord(v) &&
  isResearchRegression(v.regression) &&
  isHypothesisExecution(v.execution);

const isExecutionEvidenceBundle = (v: unknown): v is ExportedExecutionEvidenceBundle =>
  isRecord(v) &&
  typeof v.mantle_execution_id === 'string' &&
  typeof v.bundle_digest === 'string' &&
  isRecord(v.integrity_digests);

const isSecurityCoverage = (v: unknown): v is SecurityCoverageResponse =>
  isRecord(v) &&
  isRecord(v.summary) &&
  Array.isArray(v.rows) &&
  Array.isArray(v.discovered_tools);

const isUserRecord = (v: unknown): v is UserRecord =>
  isRecord(v) &&
  typeof v.user_id === 'string' &&
  typeof v.username === 'string' &&
  typeof v.role === 'string';

const isSessionStatus = (v: unknown): v is SessionStatusResponse =>
  isRecord(v) &&
  typeof v.authenticated === 'boolean' &&
  typeof v.auth_required === 'boolean' &&
  typeof v.env === 'string';

const isPaginatedUsers = (v: unknown): v is PaginatedUsersResponse =>
  isRecord(v) && typeof v.total === 'number' && Array.isArray(v.items);

const isOrgSettings = (v: unknown): v is OrganizationSettingsRecord =>
  isRecord(v) &&
  typeof v.organization_name === 'string' &&
  typeof v.evidence_retention_days === 'number';

const isPaginatedAuditEvents = (v: unknown): v is PaginatedAuditEventsResponse =>
  isRecord(v) && typeof v.total === 'number' && Array.isArray(v.items);

const isOperationalReadiness = (v: unknown): v is OperationalReadinessResponse =>
  isRecord(v) &&
  typeof v.overall_status === 'string' &&
  typeof v.env === 'string' &&
  Array.isArray(v.checks);

export const mantleApi = {
  getHealth(signal?: AbortSignal): Promise<HealthResponse> {
    const healthPath = getBaseUrl() ? '/health' : '/api/health';
    return requestJson<HealthResponse>(
      healthPath,
      { method: 'GET', signal },
      10000,
      isHealth
    );
  },

  getCatalog(signal?: AbortSignal): Promise<AttackScenario[]> {
    return requestJson<AttackScenario[]>(
      '/api/redteam/catalog',
      { method: 'GET', signal },
      15000,
      isScenarioList
    );
  },

  listRuns(limit = 20, offset = 0, signal?: AbortSignal): Promise<PaginatedRunsResponse> {
    return requestJson<PaginatedRunsResponse>(
      `/api/redteam/runs?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`,
      { method: 'GET', signal },
      15000,
      isRunsPage
    );
  },

  createRun(payload: RedTeamRunRequest, signal?: AbortSignal): Promise<RedTeamRun> {
    return requestJson<RedTeamRun>(
      '/api/redteam/runs',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      45000,
      isRedTeamRun
    );
  },

  getRunDetail(runId: string, signal?: AbortSignal): Promise<RedTeamRunDetailResponse> {
    return requestJson<RedTeamRunDetailResponse>(
      `/api/redteam/runs/${encodeURIComponent(runId)}`,
      { method: 'GET', signal },
      15000,
      isRunDetail
    );
  },

  getRunEvidence(runId: string, signal?: AbortSignal): Promise<RunEvidenceResponse> {
    return requestJson<RunEvidenceResponse>(
      `/api/redteam/runs/${encodeURIComponent(runId)}/evidence`,
      { method: 'GET', signal },
      15000,
      isRunEvidence
    );
  },

  exportRunReport(runId: string, signal?: AbortSignal): Promise<ExportedSecurityReport> {
    return requestJson<ExportedSecurityReport>(
      `/api/redteam/runs/${encodeURIComponent(runId)}/export`,
      { method: 'GET', signal },
      15000,
      isExportedReport
    );
  },

  replayRun(
    runId: string,
    payload: ReplayRequest = {},
    signal?: AbortSignal
  ): Promise<ReplayRunResponse> {
    return requestJson<ReplayRunResponse>(
      `/api/redteam/runs/${encodeURIComponent(runId)}/replay`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      45000,
      isReplayResponse
    );
  },

  listRegressions(signal?: AbortSignal): Promise<RegressionTestDefinition[]> {
    return requestJson<RegressionTestDefinition[]>(
      '/api/redteam/regressions',
      { method: 'GET', signal },
      15000,
      isRegressionList
    );
  },

  createRegression(
    payload: RegressionTestCreateRequest,
    signal?: AbortSignal
  ): Promise<RegressionTestDefinition> {
    return requestJson<RegressionTestDefinition>(
      '/api/redteam/regressions',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isRegressionDef
    );
  },

  rerunRegression(
    regressionId: string,
    signal?: AbortSignal
  ): Promise<RegressionRerunResult> {
    return requestJson<RegressionRerunResult>(
      `/api/redteam/regressions/${encodeURIComponent(regressionId)}/rerun`,
      {
        method: 'POST',
        signal,
      },
      45000,
      isRegressionRerun
    );
  },

  listMcpConnections(limit = 20, signal?: AbortSignal): Promise<MCPDiscoveryResult[]> {
    return requestJson<MCPDiscoveryResult[]>(
      `/api/mcp/connections?limit=${limit}`,
      { method: 'GET', signal },
      15000,
      isMcpDiscoveryList
    );
  },

  testMcpConnection(
    serverId: 'local-vendor-protected' | 'local-vendor-insecure',
    signal?: AbortSignal
  ): Promise<MCPDiscoveryResult> {
    return requestJson<MCPDiscoveryResult>(
      '/api/mcp/connections/test',
      {
        method: 'POST',
        body: JSON.stringify({ server_id: serverId, include_ai_advisory: false }),
        signal,
      },
      30000,
      isMcpDiscovery
    );
  },

  listExternalMcpServers(signal?: AbortSignal): Promise<ExternalMCPServerInfo[]> {
    return requestJson<ExternalMCPServerInfo[]>(
      '/api/mcp/external/servers',
      { method: 'GET', signal },
      15000,
      isExternalMcpServerList
    );
  },

  testExternalMcpServer(
    serverId: string,
    includeAiAdvisory = false,
    signal?: AbortSignal
  ): Promise<MCPDiscoveryResult> {
    return requestJson<MCPDiscoveryResult>(
      `/api/mcp/external/servers/${encodeURIComponent(serverId)}/test`,
      {
        method: 'POST',
        body: JSON.stringify({ include_ai_advisory: includeAiAdvisory }),
        signal,
      },
      30000,
      isMcpDiscovery
    );
  },

  getExternalMcpServerTools(
    serverId: string,
    signal?: AbortSignal
  ): Promise<MCPDiscoveryResult> {
    return requestJson<MCPDiscoveryResult>(
      `/api/mcp/external/servers/${encodeURIComponent(serverId)}/tools`,
      { method: 'GET', signal },
      15000,
      isMcpDiscovery
    );
  },

  getResearchHealth(signal?: AbortSignal): Promise<ResearchHealthStatus> {
    return requestJson<ResearchHealthStatus>(
      '/api/research/health',
      { method: 'GET', signal },
      15000,
      isResearchHealth
    );
  },

  searchResearchKnowledge(
    q = '',
    sourceType?: 'owasp_agentic_2026' | 'mantle_attack_catalog',
    limit = 20,
    signal?: AbortSignal
  ): Promise<KnowledgeSearchResponse> {
    const params = new URLSearchParams();
    if (q.trim()) params.set('q', q.trim());
    if (sourceType) params.set('source_type', sourceType);
    params.set('limit', String(limit));
    return requestJson<KnowledgeSearchResponse>(
      `/api/research/knowledge?${params.toString()}`,
      { method: 'GET', signal },
      15000,
      isKnowledgeSearch
    );
  },

  runResearch(
    payload: ResearchRunRequest,
    signal?: AbortSignal
  ): Promise<SecurityResearchReport> {
    return requestJson<SecurityResearchReport>(
      '/api/research/runs',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      195000,
      isResearchReport
    );
  },

  listResearchRuns(
    limit = 20,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedResearchRunsResponse> {
    return requestJson<PaginatedResearchRunsResponse>(
      `/api/research/runs?limit=${limit}&offset=${offset}`,
      { method: 'GET', signal },
      15000,
      isPaginatedResearchRuns
    );
  },

  getResearchRun(runId: string, signal?: AbortSignal): Promise<SecurityResearchReport> {
    return requestJson<SecurityResearchReport>(
      `/api/research/runs/${encodeURIComponent(runId)}`,
      { method: 'GET', signal },
      15000,
      isResearchReport
    );
  },

  getResearchCompatibility(signal?: AbortSignal): Promise<CompatibilityMatrixEntry[]> {
    return requestJson<CompatibilityMatrixEntry[]>(
      '/api/research/compatibility',
      { method: 'GET', signal },
      15000,
      isCompatibilityList
    );
  },

  prepareHypothesisPlan(
    runId: string,
    hypothesisId: string,
    requestedTemplateId?: string | null,
    signal?: AbortSignal,
    executionModeProfile?: 'protected' | 'unprotected_baseline'
  ): Promise<TestExecutionPlan> {
    const bodyPayload: Record<string, unknown> = {
      requested_template_id: requestedTemplateId ?? null,
    };
    if (executionModeProfile) {
      bodyPayload.execution_mode_profile = executionModeProfile;
    }
    return requestJson<TestExecutionPlan>(
      `/api/research/runs/${encodeURIComponent(runId)}/hypotheses/${encodeURIComponent(hypothesisId)}/plans`,
      {
        method: 'POST',
        body: JSON.stringify(bodyPayload),
        signal,
      },
      15000,
      isExecutionPlan
    );
  },

  listRunPlans(runId: string, signal?: AbortSignal): Promise<TestExecutionPlan[]> {
    return requestJson<TestExecutionPlan[]>(
      `/api/research/runs/${encodeURIComponent(runId)}/plans`,
      { method: 'GET', signal },
      15000,
      isExecutionPlanList
    );
  },

  getResearchPlan(planId: string, signal?: AbortSignal): Promise<TestExecutionPlan> {
    return requestJson<TestExecutionPlan>(
      `/api/research/plans/${encodeURIComponent(planId)}`,
      { method: 'GET', signal },
      15000,
      isExecutionPlan
    );
  },

  approveResearchPlan(
    planId: string,
    payload: PlanApprovalRequest,
    signal?: AbortSignal
  ): Promise<ApprovalGrantResponse> {
    return requestJson<ApprovalGrantResponse>(
      `/api/research/plans/${encodeURIComponent(planId)}/approve`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isApprovalGrant
    );
  },

  executeApprovedPlan(
    planId: string,
    payload: PlanExecuteRequest,
    signal?: AbortSignal
  ): Promise<HypothesisExecutionResult> {
    return requestJson<HypothesisExecutionResult>(
      `/api/research/plans/${encodeURIComponent(planId)}/execute`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      60000,
      isHypothesisExecution
    );
  },

  getResearchExecution(
    executionId: string,
    signal?: AbortSignal
  ): Promise<HypothesisExecutionResult> {
    return requestJson<HypothesisExecutionResult>(
      `/api/research/executions/${encodeURIComponent(executionId)}`,
      { method: 'GET', signal },
      15000,
      isHypothesisExecution
    );
  },

  listResearchFindings(
    runId: string,
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedFindingsResponse> {
    return requestJson<PaginatedFindingsResponse>(
      `/api/research/runs/${encodeURIComponent(runId)}/findings?limit=${limit}&offset=${offset}`,
      { method: 'GET', signal },
      15000,
      isPaginatedFindings
    );
  },

  listResearchRegressions(signal?: AbortSignal): Promise<ResearchRegressionDefinition[]> {
    return requestJson<ResearchRegressionDefinition[]>(
      '/api/research/regressions',
      { method: 'GET', signal },
      15000,
      isResearchRegressionList
    );
  },

  createResearchRegression(
    name: string,
    findingId: string,
    signal?: AbortSignal
  ): Promise<ResearchRegressionDefinition> {
    return requestJson<ResearchRegressionDefinition>(
      '/api/research/regressions',
      {
        method: 'POST',
        body: JSON.stringify({ name, finding_id: findingId }),
        signal,
      },
      15000,
      isResearchRegression
    );
  },

  rerunResearchRegression(
    regressionId: string,
    signal?: AbortSignal
  ): Promise<ResearchRegressionRerunResult> {
    return requestJson<ResearchRegressionRerunResult>(
      `/api/research/regressions/${encodeURIComponent(regressionId)}/rerun`,
      { method: 'POST', signal },
      60000,
      isResearchRegressionRerun
    );
  },

  getResearchCoverage(
    connectionId?: string | null,
    signal?: AbortSignal
  ): Promise<SecurityCoverageResponse> {
    const qs = connectionId ? `?connection_id=${encodeURIComponent(connectionId)}` : '';
    return requestJson<SecurityCoverageResponse>(
      `/api/research/coverage${qs}`,
      { method: 'GET', signal },
      15000,
      isSecurityCoverage
    );
  },

  exportExecutionEvidence(
    executionId: string,
    signal?: AbortSignal
  ): Promise<ExportedExecutionEvidenceBundle> {
    return requestJson<ExportedExecutionEvidenceBundle>(
      `/api/research/executions/${encodeURIComponent(executionId)}/export`,
      { method: 'GET', signal },
      15000,
      isExecutionEvidenceBundle
    );
  },

  listMcpTargets(signal?: AbortSignal): Promise<RegisteredMCPTargetSummary[]> {
    return requestJson<RegisteredMCPTargetSummary[]>(
      '/api/mcp/targets',
      { method: 'GET', signal },
      15000,
      isMcpTargetList
    );
  },

  getMcpTarget(targetId: string, signal?: AbortSignal): Promise<RegisteredMCPTargetSummary> {
    return requestJson<RegisteredMCPTargetSummary>(
      `/api/mcp/targets/${encodeURIComponent(targetId)}`,
      { method: 'GET', signal },
      15000,
      isMcpTargetSummary
    );
  },

  validateMcpTarget(
    targetId: string,
    signal?: AbortSignal
  ): Promise<TargetValidationResult> {
    return requestJson<TargetValidationResult>(
      `/api/mcp/targets/${encodeURIComponent(targetId)}/validate`,
      { method: 'POST', signal },
      20000,
      isTargetValidationResult
    );
  },

  discoverMcpTarget(
    targetId: string,
    includeAiAdvisory = false,
    signal?: AbortSignal
  ): Promise<MCPDiscoveryResult> {
    return requestJson<MCPDiscoveryResult>(
      `/api/mcp/targets/${encodeURIComponent(targetId)}/discover`,
      {
        method: 'POST',
        body: JSON.stringify({ include_ai_advisory: includeAiAdvisory }),
        signal,
      },
      30000,
      isMcpDiscovery
    );
  },

  getMcpTargetTools(targetId: string, signal?: AbortSignal): Promise<MCPDiscoveryResult> {
    return requestJson<MCPDiscoveryResult>(
      `/api/mcp/targets/${encodeURIComponent(targetId)}/tools`,
      { method: 'GET', signal },
      15000,
      isMcpDiscovery
    );
  },

  createAssessmentProject(
    payload: AssessmentProjectCreateRequest,
    signal?: AbortSignal
  ): Promise<AssessmentProjectRecord> {
    return requestJson<AssessmentProjectRecord>(
      '/api/assessments/projects',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isAssessmentProjectRecord
    );
  },

  listAssessmentProjects(
    limit = 20,
    offset = 0,
    targetId?: string | null,
    signal?: AbortSignal
  ): Promise<PaginatedAssessmentProjectsResponse> {
    const params = new URLSearchParams({
      limit: String(limit),
      offset: String(offset),
    });
    if (targetId && targetId.trim()) {
      params.set('target_id', targetId.trim());
    }
    return requestJson<PaginatedAssessmentProjectsResponse>(
      `/api/assessments/projects?${params.toString()}`,
      { method: 'GET', signal },
      15000,
      isPaginatedAssessmentProjects
    );
  },

  getAssessmentProject(
    projectId: string,
    signal?: AbortSignal
  ): Promise<AssessmentProjectDetailResponse> {
    return requestJson<AssessmentProjectDetailResponse>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}`,
      { method: 'GET', signal },
      15000,
      isAssessmentProjectDetail
    );
  },

  updateAssessmentProject(
    projectId: string,
    payload: AssessmentProjectUpdateRequest,
    signal?: AbortSignal
  ): Promise<AssessmentProjectRecord> {
    return requestJson<AssessmentProjectRecord>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isAssessmentProjectRecord
    );
  },

  discoverAssessmentProject(
    projectId: string,
    signal?: AbortSignal
  ): Promise<AssessmentProjectDetailResponse> {
    return requestJson<AssessmentProjectDetailResponse>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}/discover`,
      { method: 'POST', signal },
      30000,
      isAssessmentProjectDetail
    );
  },

  runAssessmentResearch(
    projectId: string,
    payload: ProjectResearchRequest = {},
    signal?: AbortSignal
  ): Promise<SecurityResearchReport> {
    return requestJson<SecurityResearchReport>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}/research`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      195000,
      isResearchReport
    );
  },

  getAssessmentFindings(
    projectId: string,
    signal?: AbortSignal
  ): Promise<ProjectFindingsResponse> {
    return requestJson<ProjectFindingsResponse>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}/findings`,
      { method: 'GET', signal },
      20000,
      isProjectFindings
    );
  },

  getAssessmentCoverage(
    projectId: string,
    signal?: AbortSignal
  ): Promise<ProjectCoverageResponse> {
    return requestJson<ProjectCoverageResponse>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}/coverage`,
      { method: 'GET', signal },
      20000,
      isProjectCoverage
    );
  },

  getAssessmentReport(
    projectId: string,
    signal?: AbortSignal
  ): Promise<ConsolidatedAssessmentReport> {
    return requestJson<ConsolidatedAssessmentReport>(
      `/api/assessments/projects/${encodeURIComponent(projectId)}/report`,
      { method: 'GET', signal },
      20000,
      isConsolidatedReport
    );
  },

  createCustomerOrg(
    payload: {
      organization_id?: string | null;
      name: string;
      slug?: string | null;
    },
    signal?: AbortSignal
  ): Promise<OrganizationRecord> {
    return requestJson<OrganizationRecord>(
      '/api/orgs',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      (v): v is OrganizationRecord =>
        isRecord(v) &&
        typeof v.organization_id === 'string' &&
        typeof v.name === 'string'
    );
  },

  getSession(signal?: AbortSignal): Promise<SessionStatusResponse> {
    return requestJson<SessionStatusResponse>(
      '/api/auth/session',
      { method: 'GET', signal },
      10000,
      isSessionStatus
    );
  },

  login(
    payload: LoginRequest,
    signal?: AbortSignal
  ): Promise<SessionStatusResponse> {
    return requestJson<SessionStatusResponse>(
      '/api/auth/login',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isSessionStatus
    );
  },

  logout(signal?: AbortSignal): Promise<{ ok: boolean; logged_out: boolean }> {
    return requestJson<{ ok: boolean; logged_out: boolean }>(
      '/api/auth/logout',
      { method: 'POST', signal },
      10000
    );
  },

  listPendingPlans(signal?: AbortSignal): Promise<TestExecutionPlan[]> {
    return requestJson<TestExecutionPlan[]>(
      '/api/research/plans/pending',
      { method: 'GET', signal },
      15000,
      isExecutionPlanList
    );
  },

  rejectResearchPlan(
    planId: string,
    payload: PlanRejectRequest = {},
    signal?: AbortSignal
  ): Promise<TestExecutionPlan> {
    return requestJson<TestExecutionPlan>(
      `/api/research/plans/${encodeURIComponent(planId)}/reject`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isExecutionPlan
    );
  },

  listAdminUsers(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedUsersResponse> {
    return requestJson<PaginatedUsersResponse>(
      `/api/admin/users?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`,
      { method: 'GET', signal },
      15000,
      isPaginatedUsers
    );
  },

  createAdminUser(
    payload: CreateUserRequest,
    signal?: AbortSignal
  ): Promise<UserRecord> {
    return requestJson<UserRecord>(
      '/api/admin/users',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isUserRecord
    );
  },

  updateAdminUser(
    userId: string,
    payload: UpdateUserRequest,
    signal?: AbortSignal
  ): Promise<UserRecord> {
    return requestJson<UserRecord>(
      `/api/admin/users/${encodeURIComponent(userId)}`,
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isUserRecord
    );
  },

  deactivateAdminUser(
    userId: string,
    signal?: AbortSignal
  ): Promise<UserRecord> {
    return requestJson<UserRecord>(
      `/api/admin/users/${encodeURIComponent(userId)}/deactivate`,
      { method: 'POST', signal },
      15000,
      isUserRecord
    );
  },

  resetAdminUserPassword(
    userId: string,
    payload: ResetPasswordRequest,
    signal?: AbortSignal
  ): Promise<UserRecord> {
    return requestJson<UserRecord>(
      `/api/admin/users/${encodeURIComponent(userId)}/reset-password`,
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isUserRecord
    );
  },

  listAdminAudit(
    limit = 50,
    offset = 0,
    signal?: AbortSignal
  ): Promise<PaginatedAuditEventsResponse> {
    return requestJson<PaginatedAuditEventsResponse>(
      `/api/admin/audit?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`,
      { method: 'GET', signal },
      15000,
      isPaginatedAuditEvents
    );
  },

  getOrgSettings(signal?: AbortSignal): Promise<OrganizationSettingsRecord> {
    return requestJson<OrganizationSettingsRecord>(
      '/api/admin/settings',
      { method: 'GET', signal },
      15000,
      isOrgSettings
    );
  },

  updateOrgSettings(
    payload: OrganizationSettingsUpdateRequest,
    signal?: AbortSignal
  ): Promise<OrganizationSettingsRecord> {
    return requestJson<OrganizationSettingsRecord>(
      '/api/admin/settings',
      {
        method: 'PATCH',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      isOrgSettings
    );
  },

  validateOrgSettings(signal?: AbortSignal): Promise<OperationalReadinessResponse> {
    return requestJson<OperationalReadinessResponse>(
      '/api/admin/settings/validate',
      { method: 'POST', signal },
      15000,
      isOperationalReadiness
    );
  },

  getOperationalHealth(signal?: AbortSignal): Promise<OperationalReadinessResponse> {
    return requestJson<OperationalReadinessResponse>(
      '/api/health/operations',
      { method: 'GET', signal },
      15000,
      isOperationalReadiness
    );
  },

  getWeb3Status(limit = 10, signal?: AbortSignal): Promise<Web3StatusSummary> {
    return requestJson<Web3StatusSummary>(
      `/api/web3/status?limit=${encodeURIComponent(limit)}`,
      { method: 'GET', signal },
      10000,
      (v): v is Web3StatusSummary =>
        isRecord(v) && v.label === 'LOCAL DEVELOPMENT CHAIN' && typeof v.chain_available === 'boolean'
    );
  },

  getAgentCredentialSummary(
    agentId: string,
    opts?: { runId?: string | null; executionId?: string | null },
    signal?: AbortSignal
  ): Promise<AgentCredentialTrustSummary> {
    const params = new URLSearchParams();
    if (opts?.runId) params.set('run_id', opts.runId);
    if (opts?.executionId) params.set('execution_id', opts.executionId);
    const qs = params.toString();
    return requestJson<AgentCredentialTrustSummary>(
      `/api/web3/agents/${encodeURIComponent(agentId)}/credential${qs ? `?${qs}` : ''}`,
      { method: 'GET', signal },
      10000,
      (v): v is AgentCredentialTrustSummary =>
        isRecord(v) && typeof v.agent_id === 'string' && typeof v.has_credential_record === 'boolean'
    );
  },

  getWeb3Attestation(
    executionId: string,
    signal?: AbortSignal
  ): Promise<AttestationLookupResponse> {
    return requestJson<AttestationLookupResponse>(
      `/api/web3/attestations/${encodeURIComponent(executionId)}`,
      { method: 'GET', signal },
      10000,
      (v): v is AttestationLookupResponse =>
        isRecord(v) && typeof v.status === 'string' && typeof v.exists === 'boolean'
    );
  },

  anchorWeb3Attestation(
    payload: {
      execution_id: string;
      target_type: 'research_execution' | 'redteam_run';
      credential_id?: string | null;
      policy_version?: string | null;
    },
    signal?: AbortSignal
  ): Promise<AttestationAnchorResult> {
    return requestJson<AttestationAnchorResult>(
      '/api/web3/attestations',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      25000,
      (v): v is AttestationAnchorResult =>
        isRecord(v) && typeof v.execution_id === 'string' && isRecord(v.attestation)
    );
  },

  verifyWeb3Bundle(
    payload: {
      bundle: Record<string, unknown>;
      expected_credential_id?: string | null;
      expected_policy_version?: string | null;
      expected_outcome?: string | null;
    },
    signal?: AbortSignal
  ): Promise<AttestationVerificationResponse> {
    return requestJson<AttestationVerificationResponse>(
      '/api/web3/attestations/verify',
      {
        method: 'POST',
        body: JSON.stringify(payload),
        signal,
      },
      15000,
      (v): v is AttestationVerificationResponse =>
        isRecord(v) && typeof v.status === 'string' && typeof v.verified === 'boolean'
    );
  },

  getTrueForgeStatus(signal?: AbortSignal): Promise<TrueForgeRuntimeStatus> {
    return requestJson<TrueForgeRuntimeStatus>(
      '/api/trueforge/status',
      { method: 'GET', signal },
      10000,
      (v): v is TrueForgeRuntimeStatus =>
        isRecord(v) &&
        typeof v.trueforge_available === 'boolean' &&
        isRecord(v.sandbox_status)
    );
  },
};
