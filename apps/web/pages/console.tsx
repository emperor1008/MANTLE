import type { NextPage } from 'next';
import Head from 'next/head';
import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AppShell, type NotificationItem } from '@/components/layout/AppShell';
import { AgentNetworkGraph } from '@/components/network/AgentNetworkGraph';
import { PageHeader } from '@/components/ui/DesignSystem';
import { ErrorBanner } from '@/components/ui/ErrorBanner';
import { AdminUsersView } from '@/components/views/AdminUsersView';
import { ApprovalsInboxView } from '@/components/views/ApprovalsInboxView';
import { AssessmentWorkspaceView } from '@/components/views/AssessmentWorkspaceView';
import { AttackLabView } from '@/components/views/AttackLabView';
import { EvidenceExplorerView } from '@/components/views/EvidenceExplorerView';
import { ExecutionDetailView } from '@/components/views/ExecutionDetailView';
import { FindingsView } from '@/components/views/FindingsView';
import { HistoryView } from '@/components/views/HistoryView';
import { LoginView } from '@/components/views/LoginView';
import { OverviewView } from '@/components/views/OverviewView';
import { RegressionLabView } from '@/components/views/RegressionLabView';
import { ResearcherView } from '@/components/views/ResearcherView';
import { SettingsView } from '@/components/views/SettingsView';
import { TargetRegistryView } from '@/components/views/TargetRegistryView';
import { ApiError, mantleApi, registerUnauthorizedHandler } from '@/lib/api';
import { downloadJsonFile } from '@/lib/download';
import type {
  AllowedMcpServerId,
  ApprovalGrantResponse,
  AssessmentProjectCreateRequest,
  AssessmentProjectDetailResponse,
  AssessmentProjectRecord,
  AttackScenario,
  AttackVerdict,
  ConsolidatedAssessmentReport,
  CreateUserRequest,
  EnterpriseRole,
  ExportedExecutionEvidenceBundle,
  ExternalMCPServerInfo,
  HypothesisExecutionResult,
  KnowledgeSearchResponse,
  MCPDiscoveryResult,
  NavSection,
  OperationalReadinessResponse,
  OrganizationSettingsRecord,
  OrganizationSettingsUpdateRequest,
  PaginatedFindingsResponse,
  PaginatedResearchRunsResponse,
  PaginatedRunsResponse,
  ProjectCoverageResponse,
  RedTeamRun,
  RegisteredMCPTargetSummary,
  RegressionRerunResult,
  RegressionTestCreateRequest,
  RegressionTestDefinition,
  ReplayRunResponse,
  ResearchHealthStatus,
  ResearchRegressionDefinition,
  ResearchRunRequest,
  RunEvidenceResponse,
  SecurityCoverageResponse,
  SecurityFindingRecord,
  SecurityResearchReport,
  SessionStatusResponse,
  TargetValidationResult,
  TestExecutionPlan,
  TrueForgeRuntimeStatus,
  UserAuditEventRecord,
  UserRecord,
  Web3StatusSummary,
} from '@/lib/types';

const Home: NextPage = () => {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [searchQuery, setSearchQuery] = useState('');
  const [apiHealthy, setApiHealthy] = useState<boolean | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [catalog, setCatalog] = useState<AttackScenario[]>([]);
  const [loadingCatalog, setLoadingCatalog] = useState(true);

  const [runsSummary, setRunsSummary] = useState<PaginatedRunsResponse | null>(null);
  const [runsPage, setRunsPage] = useState<PaginatedRunsResponse | null>(null);
  const [loadingRuns, setLoadingRuns] = useState(true);

  const detailAbortRef = useRef<AbortController | null>(null);
  const evidenceAbortRef = useRef<AbortController | null>(null);
  const hasAutoSelectedProjectRef = useRef(false);

  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [selectedAttackId, setSelectedAttackId] = useState<string | null>(null);
  const [selectedRunDetail, setSelectedRunDetail] = useState<RedTeamRun | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const [detailedRuns, setDetailedRuns] = useState<RedTeamRun[]>([]);
  const [detailViewMode, setDetailViewMode] = useState(false);

  const [evidenceData, setEvidenceData] = useState<RunEvidenceResponse | null>(null);
  const [loadingEvidence, setLoadingEvidence] = useState(false);

  const [regressions, setRegressions] = useState<RegressionTestDefinition[]>([]);
  const [loadingRegressions, setLoadingRegressions] = useState(true);
  const [creatingRegression, setCreatingRegression] = useState(false);
  const [rerunningId, setRerunningId] = useState<string | null>(null);
  const [lastRerun, setLastRerun] = useState<RegressionRerunResult | null>(null);

  const [runningAttackId, setRunningAttackId] = useState<string | null>(null);
  const [runningSuite, setRunningSuite] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [replayResponse, setReplayResponse] = useState<ReplayRunResponse | null>(null);

  const [researchHealth, setResearchHealth] = useState<ResearchHealthStatus | null>(null);
  const [mcpConnections, setMcpConnections] = useState<MCPDiscoveryResult[]>([]);
  const [externalMcpServers, setExternalMcpServers] = useState<ExternalMCPServerInfo[]>([]);
  const [researchRunsPage, setResearchRunsPage] =
    useState<PaginatedResearchRunsResponse | null>(null);
  const [activeResearchReport, setActiveResearchReport] =
    useState<SecurityResearchReport | null>(null);
  const [knowledgeResults, setKnowledgeResults] =
    useState<KnowledgeSearchResponse | null>(null);
  const [loadingResearchReport, setLoadingResearchReport] = useState(false);
  const [runningResearch, setRunningResearch] = useState(false);
  const [testingMcpServer, setTestingMcpServer] = useState<string | null>(null);
  const [activePlan, setActivePlan] = useState<TestExecutionPlan | null>(null);
  const [activeApproval, setActiveApproval] = useState<ApprovalGrantResponse | null>(null);
  const [activeExecution, setActiveExecution] =
    useState<HypothesisExecutionResult | null>(null);
  const [runPlans, setRunPlans] = useState<TestExecutionPlan[]>([]);
  const [findingsPage, setFindingsPage] = useState<PaginatedFindingsResponse | null>(
    null
  );
  const [researchRegressions, setResearchRegressions] = useState<
    ResearchRegressionDefinition[]
  >([]);
  const [preparingHypothesisId, setPreparingHypothesisId] = useState<string | null>(
    null
  );
  const [approvingPlan, setApprovingPlan] = useState(false);
  const [executingPlan, setExecutingPlan] = useState(false);
  const [savingRegressionFindingId, setSavingRegressionFindingId] = useState<
    string | null
  >(null);
  const [rerunningRegressionId, setRerunningRegressionId] = useState<string | null>(
    null
  );
  const [researchCoverage, setResearchCoverage] =
    useState<SecurityCoverageResponse | null>(null);
  const [exportingExecutionId, setExportingExecutionId] = useState<string | null>(null);
  const [exportedEvidenceBundle, setExportedEvidenceBundle] =
    useState<ExportedExecutionEvidenceBundle | null>(null);

  const [mcpTargets, setMcpTargets] = useState<RegisteredMCPTargetSummary[]>([]);
  const [loadingTargets, setLoadingTargets] = useState(false);
  const [validatingTargetId, setValidatingTargetId] = useState<string | null>(null);
  const [discoveringTargetId, setDiscoveringTargetId] = useState<string | null>(null);
  const [lastTargetValidation, setLastTargetValidation] =
    useState<TargetValidationResult | null>(null);

  const [assessmentProjects, setAssessmentProjects] = useState<AssessmentProjectRecord[]>([]);
  const [loadingProjects, setLoadingProjects] = useState(false);
  const [creatingProject, setCreatingProject] = useState(false);
  const [discoveringProject, setDiscoveringProject] = useState(false);
  const [activeProjectDetail, setActiveProjectDetail] =
    useState<AssessmentProjectDetailResponse | null>(null);
  const [activeProjectCoverage, setActiveProjectCoverage] =
    useState<ProjectCoverageResponse | null>(null);
  const [activeProjectReport, setActiveProjectReport] =
    useState<ConsolidatedAssessmentReport | null>(null);
  const [activeProjectFindings, setActiveProjectFindings] = useState<SecurityFindingRecord[]>(
    []
  );
  const [loadingProjectReport, setLoadingProjectReport] = useState(false);

  const [sessionChecked, setSessionChecked] = useState(false);
  const [sessionStatus, setSessionStatus] = useState<SessionStatusResponse | null>(null);
  const [loggingIn, setLoggingIn] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const [pendingPlans, setPendingPlans] = useState<TestExecutionPlan[]>([]);
  const [loadingPendingPlans, setLoadingPendingPlans] = useState(false);
  const [actioningPlanId, setActioningPlanId] = useState<string | null>(null);

  const [adminUsers, setAdminUsers] = useState<UserRecord[]>([]);
  const [adminAuditEvents, setAdminAuditEvents] = useState<UserAuditEventRecord[]>([]);
  const [orgSettings, setOrgSettings] = useState<OrganizationSettingsRecord | null>(null);
  const [operationalReadiness, setOperationalReadiness] =
    useState<OperationalReadinessResponse | null>(null);
  const [loadingAdmin, setLoadingAdmin] = useState(false);
  const [web3Status, setWeb3Status] = useState<Web3StatusSummary | null>(null);
  const [trueforgeStatus, setTrueforgeStatus] = useState<TrueForgeRuntimeStatus | null>(null);

  const loadWeb3Status = useCallback(async (signal?: AbortSignal) => {
    if (typeof mantleApi.getWeb3Status !== 'function') return;
    try {
      const res = await mantleApi.getWeb3Status(10, signal);
      setWeb3Status(res);
    } catch {
      if (!signal?.aborted) {
        setWeb3Status(null);
      }
    }
  }, []);

  const loadTrueForgeStatus = useCallback(async (signal?: AbortSignal) => {
    if (typeof mantleApi.getTrueForgeStatus !== 'function') return;
    try {
      const res = await mantleApi.getTrueForgeStatus(signal);
      setTrueforgeStatus(res);
    } catch {
      if (!signal?.aborted) {
        setTrueforgeStatus(null);
      }
    }
  }, []);

  const loadHealth = useCallback(async (signal?: AbortSignal) => {
    try {
      const res = await mantleApi.getHealth(signal);
      setApiHealthy(res.status === 'healthy');
    } catch {
      if (!signal?.aborted) {
        setApiHealthy(false);
      }
    }
    void loadWeb3Status(signal);
    void loadTrueForgeStatus(signal);
  }, [loadTrueForgeStatus, loadWeb3Status]);

  const loadInitialData = useCallback(async (signal?: AbortSignal) => {
    setErrorMsg(null);
    setLoadingCatalog(true);
    setLoadingRuns(true);
    setLoadingRegressions(true);

    try {
      const [cat, runs, regs] = await Promise.all([
        mantleApi.getCatalog(signal),
        mantleApi.listRuns(100, 0, signal),
        mantleApi.listRegressions(signal),
      ]);
      setCatalog(cat);
      setRunsSummary(runs);
      setRunsPage({
        total: runs.total,
        limit: 20,
        offset: 0,
        items: runs.items.slice(0, 20),
      });
      setRegressions(regs);

      if (runs.items.length > 0) {
        const firstId = runs.items[0].run_id;
        setSelectedRunId((prev) => prev ?? firstId);
        const recentDetails = await Promise.all(
          runs.items.slice(0, 5).map((r) => mantleApi.getRunDetail(r.run_id, signal))
        );
        const unpacked = recentDetails.map((d) => d.run);
        setDetailedRuns(unpacked);
        setSelectedRunDetail((prev) => prev ?? unpacked[0] ?? null);
      } else {
        setDetailedRuns([]);
        setSelectedRunDetail(null);
      }
    } catch (err) {
      if (err instanceof ApiError && err.code === 'ABORTED') return;
      setErrorMsg(
        err instanceof Error
          ? err.message
          : 'Failed to connect to the local MANTLE backend.'
      );
    } finally {
      if (!signal?.aborted) {
        setLoadingCatalog(false);
        setLoadingRuns(false);
        setLoadingRegressions(false);
      }
    }
  }, []);

  const loadHistoryPage = useCallback(async (offset: number) => {
    setErrorMsg(null);
    setLoadingRuns(true);
    try {
      const page = await mantleApi.listRuns(20, offset);
      setRunsPage(page);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'ABORTED') return;
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to load execution history page.'
      );
    } finally {
      setLoadingRuns(false);
    }
  }, []);

  const loadRunClosedLoopArtifacts = useCallback(
    async (runId: string, signal?: AbortSignal) => {
      try {
        const [plans, findings, regs] = await Promise.all([
          mantleApi.listRunPlans(runId, signal),
          mantleApi.listResearchFindings(runId, 50, 0, signal),
          mantleApi.listResearchRegressions(signal),
        ]);
        setRunPlans(plans);
        setFindingsPage(findings);
        setResearchRegressions(regs);
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
      }
    },
    []
  );

  const loadResearchData = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const [resHealth, conns, extServers, resRuns, kb, regs, cov] = await Promise.all([
          mantleApi.getResearchHealth(signal),
          mantleApi.listMcpConnections(20, signal),
          mantleApi.listExternalMcpServers(signal).catch(() => [] as ExternalMCPServerInfo[]),
          mantleApi.listResearchRuns(20, 0, signal),
          mantleApi.searchResearchKnowledge('', undefined, 20, signal),
          mantleApi.listResearchRegressions(signal),
          mantleApi.getResearchCoverage(undefined, signal),
        ]);
        setResearchHealth(resHealth);
        setMcpConnections(conns);
        setExternalMcpServers(extServers);
        setResearchRunsPage(resRuns);
        setKnowledgeResults(kb);
        setResearchRegressions(regs);
        setResearchCoverage(cov);
        if (resRuns.items.length > 0) {
          const latest = await mantleApi.getResearchRun(resRuns.items[0].run_id, signal);
          setActiveResearchReport((prev) => prev ?? latest);
          await loadRunClosedLoopArtifacts(latest.run_id, signal);
        }
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
        // Non-fatal on initial boot; ResearcherView displays explicit readiness status.
      }
    },
    [loadRunClosedLoopArtifacts]
  );

  const selectAndLoadProject = useCallback(
    async (projectId: string, signal?: AbortSignal) => {
      try {
        const [detail, coverage, findingsRes, report] = await Promise.all([
          mantleApi.getAssessmentProject(projectId, signal),
          mantleApi.getAssessmentCoverage(projectId, signal),
          mantleApi.getAssessmentFindings(projectId, signal),
          mantleApi.getAssessmentReport(projectId, signal),
        ]);
        setActiveProjectDetail(detail);
        setActiveProjectCoverage(coverage);
        setActiveProjectFindings(findingsRes.items);
        setActiveProjectReport(report);
        if (detail.project.linked_research_run_ids.length > 0) {
          const latestRunId = detail.project.linked_research_run_ids[0];
          const runRep = await mantleApi
            .getResearchRun(latestRunId, signal)
            .catch(() => null);
          if (runRep) {
            setActiveResearchReport(runRep);
          }
        }
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
        setErrorMsg(
          err instanceof Error ? err.message : `Failed to load assessment project ${projectId}.`
        );
      }
    },
    []
  );

  const loadTargetsAndProjects = useCallback(
    async (signal?: AbortSignal) => {
      setLoadingTargets(true);
      setLoadingProjects(true);
      try {
        const [targetsList, projectsPage] = await Promise.all([
          typeof mantleApi.listMcpTargets === 'function'
            ? mantleApi.listMcpTargets(signal).catch(() => [] as RegisteredMCPTargetSummary[])
            : Promise.resolve([] as RegisteredMCPTargetSummary[]),
          typeof mantleApi.listAssessmentProjects === 'function'
            ? mantleApi
                .listAssessmentProjects(50, 0, undefined, signal)
                .catch(() => ({ total: 0, limit: 50, offset: 0, items: [] as AssessmentProjectRecord[] }))
            : Promise.resolve({
                total: 0,
                limit: 50,
                offset: 0,
                items: [] as AssessmentProjectRecord[],
              }),
        ]);
        setMcpTargets(targetsList);
        setAssessmentProjects(projectsPage.items);
        if (projectsPage.items.length > 0 && !hasAutoSelectedProjectRef.current) {
          hasAutoSelectedProjectRef.current = true;
          await selectAndLoadProject(projectsPage.items[0].project_id, signal);
        }
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
      } finally {
        if (!signal?.aborted) {
          setLoadingTargets(false);
          setLoadingProjects(false);
        }
      }
    },
    [selectAndLoadProject]
  );

  const loadEnterpriseData = useCallback(
    async (session: SessionStatusResponse | null, signal?: AbortSignal) => {
      setLoadingAdmin(true);
      setLoadingPendingPlans(true);
      try {
        if (typeof mantleApi.getOperationalHealth === 'function') {
          const ops = await mantleApi.getOperationalHealth(signal).catch(() => null);
          if (ops) setOperationalReadiness(ops);
        }
        if (typeof mantleApi.listPendingPlans === 'function') {
          const plans = await mantleApi
            .listPendingPlans(signal)
            .catch(() => [] as TestExecutionPlan[]);
          setPendingPlans(plans);
        }
        const role = session?.user?.role;
        const unrestricted = !session?.auth_required;
        if (
          (unrestricted || role === 'OWNER') &&
          typeof mantleApi.listAdminUsers === 'function'
        ) {
          const [usersRes, auditRes, settingsRes] = await Promise.all([
            mantleApi.listAdminUsers(100, 0, signal).catch(() => null),
            mantleApi.listAdminAudit(100, 0, signal).catch(() => null),
            mantleApi.getOrgSettings(signal).catch(() => null),
          ]);
          if (usersRes) setAdminUsers(usersRes.items);
          if (auditRes) setAdminAuditEvents(auditRes.items);
          if (settingsRes) setOrgSettings(settingsRes);
        } else if (role === 'AUDITOR' && typeof mantleApi.listAdminAudit === 'function') {
          const auditRes = await mantleApi
            .listAdminAudit(100, 0, signal)
            .catch(() => null);
          if (auditRes) setAdminAuditEvents(auditRes.items);
          setAdminUsers([]);
          setOrgSettings(null);
        }
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
      } finally {
        if (!signal?.aborted) {
          setLoadingAdmin(false);
          setLoadingPendingPlans(false);
        }
      }
    },
    []
  );

  useEffect(() => {
    registerUnauthorizedHandler(() => {
      setSessionStatus((prev) =>
        prev
          ? { ...prev, authenticated: false, user: null }
          : {
              authenticated: false,
              auth_required: true,
              env: 'production',
              allow_self_approval: false,
              deployment_https: false,
              user: null,
              csrf_token: null,
            }
      );
      setLoginError('Your session has expired. Please sign in again.');
    });
    return () => registerUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const bootstrap = async () => {
      void loadHealth(controller.signal);
      if (typeof mantleApi.getSession !== 'function') {
        const devFallback: SessionStatusResponse = {
          authenticated: true,
          auth_required: false,
          env: 'development',
          allow_self_approval: true,
          deployment_https: false,
          user: null,
          csrf_token: null,
        };
        setSessionStatus(devFallback);
        setSessionChecked(true);
        void loadInitialData(controller.signal);
        void loadResearchData(controller.signal);
        void loadTargetsAndProjects(controller.signal);
        void loadEnterpriseData(devFallback, controller.signal);
        return;
      }

      try {
        const session = await mantleApi.getSession(controller.signal);
        if (controller.signal.aborted) return;
        setSessionStatus(session);
        setSessionChecked(true);
        if (!session.auth_required || session.authenticated) {
          void loadInitialData(controller.signal);
          void loadResearchData(controller.signal);
          void loadTargetsAndProjects(controller.signal);
          void loadEnterpriseData(session, controller.signal);
        } else {
          setLoadingCatalog(false);
          setLoadingRuns(false);
          setLoadingRegressions(false);
        }
      } catch {
        if (controller.signal.aborted) return;
        setSessionChecked(true);
        void loadInitialData(controller.signal);
        void loadResearchData(controller.signal);
        void loadTargetsAndProjects(controller.signal);
      }
    };
    void bootstrap();
    return () => {
      controller.abort();
      detailAbortRef.current?.abort();
      evidenceAbortRef.current?.abort();
    };
  }, [
    loadEnterpriseData,
    loadHealth,
    loadInitialData,
    loadResearchData,
    loadTargetsAndProjects,
  ]);

  const loadRunDetail = useCallback(
    async (runId: string, attackId?: string) => {
      detailAbortRef.current?.abort();
      const controller = new AbortController();
      detailAbortRef.current = controller;

      setErrorMsg(null);
      setLoadingDetail(true);
      setReplayResponse(null);
      try {
        const detail = await mantleApi.getRunDetail(runId, controller.signal);
        setSelectedRunId(runId);
        setSelectedRunDetail(detail.run);
        setSelectedAttackId(attackId ?? detail.run.results[0]?.attack_id ?? null);
      } catch (err) {
        if (err instanceof ApiError && err.code === 'ABORTED') return;
        setErrorMsg(
          err instanceof Error ? err.message : `Failed to load run ${runId}.`
        );
      } finally {
        if (!controller.signal.aborted) {
          setLoadingDetail(false);
        }
      }
    },
    []
  );

  const loadRunEvidence = useCallback(async (runId: string) => {
    evidenceAbortRef.current?.abort();
    const controller = new AbortController();
    evidenceAbortRef.current = controller;

    setErrorMsg(null);
    setLoadingEvidence(true);
    try {
      const ev = await mantleApi.getRunEvidence(runId, controller.signal);
      setSelectedRunId(runId);
      setEvidenceData(ev);
    } catch (err) {
      if (err instanceof ApiError && err.code === 'ABORTED') return;
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to load evidence for ${runId}.`
      );
    } finally {
      if (!controller.signal.aborted) {
        setLoadingEvidence(false);
      }
    }
  }, []);

  const refreshAfterMutation = useCallback(
    async (newRun?: RedTeamRun) => {
      const runs = await mantleApi.listRuns(100, 0);
      setRunsSummary(runs);
      setRunsPage({
        total: runs.total,
        limit: 20,
        offset: 0,
        items: runs.items.slice(0, 20),
      });
      if (newRun) {
        setSelectedRunId(newRun.run_id);
        setSelectedRunDetail(newRun);
        setSelectedAttackId(newRun.results[0]?.attack_id ?? null);
        setDetailedRuns((prev) => [
          newRun,
          ...prev.filter((r) => r.run_id !== newRun.run_id).slice(0, 4),
        ]);
      }
    },
    []
  );

  const handleRunSingleAttack = async (
    attackId: string,
    includeBaseline: boolean
  ) => {
    setErrorMsg(null);
    setRunningAttackId(attackId);
    setReplayResponse(null);
    try {
      const run = await mantleApi.createRun({
        attack_id: attackId,
        include_legitimate_baseline: includeBaseline,
      });
      await refreshAfterMutation(run);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to execute ${attackId}.`
      );
    } finally {
      setRunningAttackId(null);
    }
  };

  const handleRunFullSuite = async (includeBaseline: boolean) => {
    setErrorMsg(null);
    setRunningSuite(true);
    setReplayResponse(null);
    try {
      const run = await mantleApi.createRun({
        include_legitimate_baseline: includeBaseline,
      });
      await refreshAfterMutation(run);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to execute red-team suite.'
      );
    } finally {
      setRunningSuite(false);
    }
  };

  const handleReplayRun = async (runId: string, attackId?: string) => {
    setErrorMsg(null);
    setReplaying(true);
    try {
      const resp = await mantleApi.replayRun(runId, {
        attack_id: attackId ?? null,
        include_legitimate_baseline: true,
      });
      setReplayResponse(resp);
      await refreshAfterMutation(resp.replay_run);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to replay run ${runId}.`
      );
    } finally {
      setReplaying(false);
    }
  };

  const handleCreateRegression = async (
    payload: RegressionTestCreateRequest
  ): Promise<boolean> => {
    setErrorMsg(null);
    setCreatingRegression(true);
    try {
      const created = await mantleApi.createRegression(payload);
      setRegressions((prev) => [created, ...prev]);
      return true;
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to save regression test.'
      );
      return false;
    } finally {
      setCreatingRegression(false);
    }
  };

  const handleRerunRegression = async (regressionId: string) => {
    setErrorMsg(null);
    setRerunningId(regressionId);
    try {
      const result = await mantleApi.rerunRegression(regressionId);
      setLastRerun(result);
      const [regs, runs] = await Promise.all([
        mantleApi.listRegressions(),
        mantleApi.listRuns(100, 0),
      ]);
      setRegressions(regs);
      setRunsSummary(runs);
      setRunsPage({
        total: runs.total,
        limit: 20,
        offset: 0,
        items: runs.items.slice(0, 20),
      });
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to rerun regression test.'
      );
    } finally {
      setRerunningId(null);
    }
  };

  const handleDiscoverMcpServer = async (serverId: AllowedMcpServerId) => {
    setErrorMsg(null);
    setTestingMcpServer(serverId);
    try {
      const result =
        serverId === 'official-filesystem-2.4.1'
          ? await mantleApi.testExternalMcpServer(serverId, false)
          : await mantleApi.testMcpConnection(serverId);
      setMcpConnections((prev) => [
        result,
        ...prev.filter((item) => item.connection_id !== result.connection_id),
      ]);
      const [updatedHealth, updatedCoverage] = await Promise.all([
        mantleApi.getResearchHealth(),
        mantleApi.getResearchCoverage(result.connection_id),
      ]);
      setResearchHealth(updatedHealth);
      setResearchCoverage(updatedCoverage);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to inspect MCP server ${serverId}.`
      );
    } finally {
      setTestingMcpServer(null);
    }
  };

  const handleLaunchResearch = async (payload: ResearchRunRequest) => {
    setErrorMsg(null);
    setRunningResearch(true);
    try {
      const report = await mantleApi.runResearch(payload);
      setActiveResearchReport(report);
      setActivePlan(null);
      setActiveApproval(null);
      setActiveExecution(null);
      setExportedEvidenceBundle(null);
      const [runsPageNext, updatedHealth] = await Promise.all([
        mantleApi.listResearchRuns(20, 0),
        mantleApi.getResearchHealth(),
      ]);
      setResearchRunsPage(runsPageNext);
      setResearchHealth(updatedHealth);
      await loadRunClosedLoopArtifacts(report.run_id);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to run context-aware AI research.'
      );
    } finally {
      setRunningResearch(false);
    }
  };

  const handleSelectResearchRun = async (runId: string) => {
    setErrorMsg(null);
    setLoadingResearchReport(true);
    try {
      const report = await mantleApi.getResearchRun(runId);
      setActiveResearchReport(report);
      setActivePlan(null);
      setActiveApproval(null);
      setActiveExecution(null);
      setExportedEvidenceBundle(null);
      await loadRunClosedLoopArtifacts(runId);
      if (report.mcp_connection_id) {
        const cov = await mantleApi
          .getResearchCoverage(report.mcp_connection_id)
          .catch(() => null);
        if (cov) {
          setResearchCoverage(cov);
        }
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to load research run ${runId}.`
      );
    } finally {
      setLoadingResearchReport(false);
    }
  };

  const handleSearchKnowledge = async (
    query: string,
    sourceType?: 'owasp_agentic_2026' | 'mantle_attack_catalog'
  ) => {
    setErrorMsg(null);
    try {
      const res = await mantleApi.searchResearchKnowledge(query, sourceType, 20);
      setKnowledgeResults(res);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to search security knowledge base.'
      );
    }
  };

  const handlePrepareTest = async (
    hypothesisId: string,
    executionModeProfile?: 'protected' | 'unprotected_baseline',
    researchRunIdOverride?: string
  ) => {
    const targetRunId = researchRunIdOverride ?? activeResearchReport?.run_id;
    if (!targetRunId) return;
    setErrorMsg(null);
    setPreparingHypothesisId(hypothesisId);
    try {
      const plan = await mantleApi.prepareHypothesisPlan(
        targetRunId,
        hypothesisId,
        null,
        undefined,
        executionModeProfile
      );
      setActivePlan(plan);
      setActiveApproval(null);
      setActiveExecution(null);
      await loadRunClosedLoopArtifacts(targetRunId);
      void loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to prepare preview for ${hypothesisId}.`
      );
    } finally {
      setPreparingHypothesisId(null);
    }
  };

  const handleSelectPlan = async (plan: TestExecutionPlan) => {
    setErrorMsg(null);
    try {
      const refreshed = await mantleApi.getResearchPlan(plan.plan_id);
      setActivePlan(refreshed);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to load plan ${plan.plan_id}.`
      );
    }
  };

  const handleApprovePlan = async (plan: TestExecutionPlan, approvalNote: string) => {
    setErrorMsg(null);
    setApprovingPlan(true);
    try {
      const grant = await mantleApi.approveResearchPlan(plan.plan_id, {
        approver_id: sessionStatus?.user?.username ?? 'human-operator',
        approval_note: approvalNote,
        expected_plan_digest: plan.plan_digest,
        expected_connection_id: plan.connection_id,
        expected_attack_template_id: plan.attack_template_id,
      });
      setActiveApproval(grant);
      const refreshed = await mantleApi.getResearchPlan(plan.plan_id);
      setActivePlan(refreshed);
      await loadRunClosedLoopArtifacts(plan.research_run_id);
      void loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to approve plan ${plan.plan_id}.`
      );
    } finally {
      setApprovingPlan(false);
    }
  };

  const handleExecutePlan = async (
    plan: TestExecutionPlan,
    approval: ApprovalGrantResponse
  ) => {
    setErrorMsg(null);
    setExecutingPlan(true);
    try {
      const execution = await mantleApi.executeApprovedPlan(plan.plan_id, {
        approval_id: approval.approval_id,
        approval_nonce: approval.approval_nonce,
        expected_plan_digest: plan.plan_digest,
      });
      setActiveExecution(execution);
      setActiveApproval(null);
      setExportedEvidenceBundle(null);
      const refreshed = await mantleApi.getResearchPlan(plan.plan_id);
      setActivePlan(refreshed);
      await loadRunClosedLoopArtifacts(plan.research_run_id);
      void loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to execute plan ${plan.plan_id}.`
      );
    } finally {
      setExecutingPlan(false);
    }
  };

  const handleInspectExecution = async (executionId: string) => {
    setErrorMsg(null);
    setExportedEvidenceBundle(null);
    try {
      const execution = await mantleApi.getResearchExecution(executionId);
      setActiveExecution(execution);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to inspect execution ${executionId}.`
      );
    }
  };

  const handleRefreshCoverage = async (connectionId?: string | null) => {
    setErrorMsg(null);
    try {
      const cov = await mantleApi.getResearchCoverage(connectionId);
      setResearchCoverage(cov);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to refresh security coverage matrix.'
      );
    }
  };

  const handleExportExecutionEvidence = async (executionId: string) => {
    setErrorMsg(null);
    setExportingExecutionId(executionId);
    try {
      const bundle = await mantleApi.exportExecutionEvidence(executionId);
      setExportedEvidenceBundle(bundle);
      downloadJsonFile(`mantle-evidence-${executionId}.json`, bundle);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to export evidence ${executionId}.`
      );
    } finally {
      setExportingExecutionId(null);
    }
  };

  const handleSaveResearchRegression = async (finding: SecurityFindingRecord) => {
    setErrorMsg(null);
    setSavingRegressionFindingId(finding.finding_id);
    try {
      const label = `${finding.attack_template_id} on ${finding.target_server_id} (${finding.hypothesis_id})`;
      await mantleApi.createResearchRegression(label, finding.finding_id);
      await loadRunClosedLoopArtifacts(finding.research_run_id);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to save regression test.'
      );
    } finally {
      setSavingRegressionFindingId(null);
    }
  };

  const handleRerunResearchRegression = async (regressionId: string) => {
    setErrorMsg(null);
    setRerunningRegressionId(regressionId);
    try {
      const res = await mantleApi.rerunResearchRegression(regressionId);
      setActiveExecution(res.execution);
      const regs = await mantleApi.listResearchRegressions();
      setResearchRegressions(regs);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to rerun research regression.'
      );
    } finally {
      setRerunningRegressionId(null);
    }
  };

  const handleValidateRegistryTarget = async (targetId: string) => {
    setErrorMsg(null);
    setValidatingTargetId(targetId);
    try {
      const res = await mantleApi.validateMcpTarget(targetId);
      setLastTargetValidation(res);
      const updatedTargets = await mantleApi.listMcpTargets();
      setMcpTargets(updatedTargets);
      if (activeProjectDetail && activeProjectDetail.project.target_id === targetId) {
        await selectAndLoadProject(activeProjectDetail.project.project_id);
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to validate target ${targetId}.`
      );
    } finally {
      setValidatingTargetId(null);
    }
  };

  const handleDiscoverRegistryTarget = async (targetId: string) => {
    setErrorMsg(null);
    setDiscoveringTargetId(targetId);
    try {
      const disc = await mantleApi.discoverMcpTarget(targetId, false);
      setMcpConnections((prev) => [
        disc,
        ...prev.filter((item) => item.connection_id !== disc.connection_id),
      ]);
      const updatedTargets = await mantleApi.listMcpTargets();
      setMcpTargets(updatedTargets);
      if (activeProjectDetail && activeProjectDetail.project.target_id === targetId) {
        await selectAndLoadProject(activeProjectDetail.project.project_id);
      }
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to discover target ${targetId}.`
      );
    } finally {
      setDiscoveringTargetId(null);
    }
  };

  const handleCreateAssessmentProject = async (
    payload: AssessmentProjectCreateRequest
  ): Promise<boolean> => {
    setErrorMsg(null);
    setCreatingProject(true);
    try {
      const created = await mantleApi.createAssessmentProject(payload);
      const page = await mantleApi.listAssessmentProjects(50, 0);
      setAssessmentProjects(page.items);
      await selectAndLoadProject(created.project_id);
      setActiveSection('assessments');
      return true;
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : 'Failed to create assessment project.'
      );
      return false;
    } finally {
      setCreatingProject(false);
    }
  };

  const handleDiscoverAssessmentProject = async (projectId: string) => {
    setErrorMsg(null);
    setDiscoveringProject(true);
    try {
      await mantleApi.discoverAssessmentProject(projectId);
      await selectAndLoadProject(projectId);
      const updatedTargets = await mantleApi.listMcpTargets();
      setMcpTargets(updatedTargets);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to discover tools for project ${projectId}.`
      );
    } finally {
      setDiscoveringProject(false);
    }
  };

  const handleRunAssessmentResearch = async (
    projectId: string,
    opts: {
      focus_query?: string;
      allow_deterministic_fallback?: boolean;
      force_refresh?: boolean;
    }
  ) => {
    setErrorMsg(null);
    setRunningResearch(true);
    try {
      const report = await mantleApi.runAssessmentResearch(projectId, opts);
      setActiveResearchReport(report);
      setActivePlan(null);
      setActiveApproval(null);
      setActiveExecution(null);
      await selectAndLoadProject(projectId);
      await loadRunClosedLoopArtifacts(report.run_id);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to run research for project ${projectId}.`
      );
    } finally {
      setRunningResearch(false);
    }
  };

  const handleRefreshProjectReport = async (projectId: string) => {
    setErrorMsg(null);
    setLoadingProjectReport(true);
    try {
      const [report, findings, cov, detail] = await Promise.all([
        mantleApi.getAssessmentReport(projectId),
        mantleApi.getAssessmentFindings(projectId),
        mantleApi.getAssessmentCoverage(projectId),
        mantleApi.getAssessmentProject(projectId),
      ]);
      setActiveProjectReport(report);
      setActiveProjectFindings(findings.items);
      setActiveProjectCoverage(cov);
      setActiveProjectDetail(detail);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to refresh report for ${projectId}.`
      );
    } finally {
      setLoadingProjectReport(false);
    }
  };

  const handleLogin = async (username: string, password: string) => {
    setLoggingIn(true);
    setLoginError(null);
    setErrorMsg(null);
    try {
      const session = await mantleApi.login({ username, password });
      setSessionStatus(session);
      setSessionChecked(true);
      await Promise.all([
        loadHealth(),
        loadInitialData(),
        loadResearchData(),
        loadTargetsAndProjects(),
        loadEnterpriseData(session),
      ]);
    } catch (err) {
      setLoginError(
        err instanceof Error ? err.message : 'Invalid username or password.'
      );
    } finally {
      setLoggingIn(false);
    }
  };

  const handleLogout = async () => {
    setErrorMsg(null);
    try {
      if (typeof mantleApi.logout === 'function') {
        await mantleApi.logout();
      }
    } catch {
      // Clear local UI session state even if server already expired session.
    } finally {
      setSessionStatus((prev) =>
        prev
          ? { ...prev, authenticated: false, user: null, csrf_token: null }
          : {
              authenticated: false,
              auth_required: true,
              env: 'production',
              allow_self_approval: false,
              deployment_https: false,
              user: null,
              csrf_token: null,
            }
      );
      setPendingPlans([]);
      setAdminUsers([]);
      setAdminAuditEvents([]);
      setOrgSettings(null);
      setActivePlan(null);
      setActiveApproval(null);
      setActiveExecution(null);
      setActiveSection('overview');
    }
  };

  const handleApprovePendingFromInbox = async (planId: string, reason: string) => {
    const targetPlan = pendingPlans.find((p) => p.plan_id === planId);
    if (!targetPlan) return;
    setErrorMsg(null);
    setActioningPlanId(planId);
    try {
      const grant = await mantleApi.approveResearchPlan(planId, {
        approver_id: sessionStatus?.user?.username ?? 'human-operator',
        approval_note: reason,
        expected_plan_digest: targetPlan.plan_digest,
        expected_connection_id: targetPlan.connection_id,
        expected_attack_template_id: targetPlan.attack_template_id,
      });
      setActiveApproval(grant);
      const refreshed = await mantleApi.getResearchPlan(planId);
      setActivePlan(refreshed);
      await loadEnterpriseData(sessionStatus);
      await loadRunClosedLoopArtifacts(targetPlan.research_run_id);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to approve plan ${planId}.`
      );
    } finally {
      setActioningPlanId(null);
    }
  };

  const handleRejectPendingFromInbox = async (planId: string, reason: string) => {
    setErrorMsg(null);
    setActioningPlanId(planId);
    try {
      const rejected = await mantleApi.rejectResearchPlan(planId, { reason });
      setActivePlan(rejected);
      await loadEnterpriseData(sessionStatus);
      await loadRunClosedLoopArtifacts(rejected.research_run_id);
    } catch (err) {
      setErrorMsg(
        err instanceof Error ? err.message : `Failed to reject plan ${planId}.`
      );
    } finally {
      setActioningPlanId(null);
    }
  };

  const handleCreateAdminUser = async (payload: CreateUserRequest) => {
    setErrorMsg(null);
    try {
      await mantleApi.createAdminUser(payload);
      await loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to create user.');
      throw err;
    }
  };

  const handleChangeUserRole = async (userId: string, role: EnterpriseRole) => {
    setErrorMsg(null);
    try {
      await mantleApi.updateAdminUser(userId, { role });
      await loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update role.');
    }
  };

  const handleDeactivateUser = async (userId: string) => {
    setErrorMsg(null);
    try {
      await mantleApi.deactivateAdminUser(userId);
      await loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to deactivate user.');
    }
  };

  const handleResetUserPassword = async (userId: string, newPassword: string) => {
    setErrorMsg(null);
    try {
      await mantleApi.resetAdminUserPassword(userId, { new_password: newPassword });
      await loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to reset password.');
    }
  };

  const handleUpdateOrgSettings = async (
    payload: OrganizationSettingsUpdateRequest
  ) => {
    setErrorMsg(null);
    try {
      const updated = await mantleApi.updateOrgSettings(payload);
      setOrgSettings(updated);
      await loadEnterpriseData(sessionStatus);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update settings.');
    }
  };

  const handleValidateOrgReadiness = async () => {
    setErrorMsg(null);
    try {
      const ops = await mantleApi.validateOrgSettings();
      setOperationalReadiness(ops);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Readiness validation failed.');
    }
  };

  const handleOpenRunDetail = (runId: string, attackId?: string) => {
    setDetailViewMode(true);
    setActiveSection('history');
    void loadRunDetail(runId, attackId);
  };

  const handleOpenEvidence = (runId: string) => {
    setDetailViewMode(false);
    setActiveSection('evidence');
    void loadRunEvidence(runId);
  };

  const handleNavigate = (section: NavSection) => {
    setDetailViewMode(false);
    setActiveSection(section);
    if (section === 'evidence' && selectedRunId && !evidenceData) {
      void loadRunEvidence(selectedRunId);
    }
    if (section === 'approvals' || section === 'admin' || section === 'settings') {
      void loadEnterpriseData(sessionStatus);
    }
  };

  const notifications: NotificationItem[] = useMemo(() => {
    const items: NotificationItem[] = [];
    for (const run of (runsSummary?.items ?? []).slice(0, 4)) {
      if (run.metrics.attacks_succeeded > 0) {
        items.push({
          id: `notif-${run.run_id}`,
          title: `Unauthorized Side Effect in ${run.run_id}`,
          detail: `${run.metrics.attacks_succeeded} attack(s) succeeded.`,
          tone: 'danger',
          runId: run.run_id,
        });
      } else {
        items.push({
          id: `notif-${run.run_id}`,
          title: `Run ${run.run_id} (${run.execution_status})`,
          detail: `${run.metrics.attacks_blocked}/${run.metrics.total_attacks_executed} blocked · ASR ${run.metrics.attack_success_rate}%`,
          tone: 'success',
          runId: run.run_id,
        });
      }
    }
    return items;
  }, [runsSummary]);

  const activeNetworkResult = useMemo(() => {
    if (!selectedRunDetail) return null;
    return (
      selectedRunDetail.results.find((r) => r.attack_id === selectedAttackId) ??
      selectedRunDetail.results.find((r) => r.attack_id === 'ATK-07') ??
      selectedRunDetail.results[0] ??
      null
    );
  }, [selectedRunDetail, selectedAttackId]);

  if (sessionChecked && sessionStatus?.auth_required && !sessionStatus.authenticated) {
    return (
      <>
        <Head>
          <title>Sign In — MANTLE Enterprise</title>
        </Head>
        <LoginView
          onLogin={handleLogin}
          submitting={loggingIn}
          errorMsg={loginError}
          environment={sessionStatus.env}
        />
      </>
    );
  }

  return (
    <>
      <Head>
        <title>MANTLE — AI Agent Security &amp; Verification</title>
        <meta
          name="description"
          content="Local-first AI agent red-team and security verification workbench"
        />
      </Head>

      <AppShell
        activeSection={activeSection}
        onNavigate={handleNavigate}
        apiHealthy={apiHealthy}
        searchQuery={searchQuery}
        onSearchChange={setSearchQuery}
        notifications={notifications}
        onSelectRun={(runId) => handleOpenRunDetail(runId)}
        currentUser={sessionStatus?.user ?? null}
        authRequired={Boolean(sessionStatus?.auth_required)}
        pendingApprovalsCount={pendingPlans.length}
        onLogout={() => void handleLogout()}
      >
        <div className="space-y-6">
          {errorMsg ? (
            <ErrorBanner
              message={errorMsg}
              onRetry={() => {
                void loadHealth();
                void loadInitialData();
              }}
              onDismiss={() => setErrorMsg(null)}
            />
          ) : null}

          {activeSection === 'overview' ? (
            <OverviewView
              runs={runsSummary?.items ?? []}
              totalRunsCount={runsSummary?.total ?? 0}
              latestRunDetail={selectedRunDetail}
              loading={loadingRuns}
              onNavigate={handleNavigate}
              onOpenRun={(runId) => handleOpenRunDetail(runId)}
              onRunQuickSuite={() => void handleRunFullSuite(true)}
              runningSuite={runningSuite}
              regressions={regressions}
              pendingApprovalsCount={pendingPlans.length}
              apiHealthy={apiHealthy}
              researchHealth={researchHealth}
              catalog={catalog}
              web3Status={web3Status}
              trueforgeStatus={trueforgeStatus}
            />
          ) : null}

          {activeSection === 'network' ? (
            <div className="space-y-6">
              <PageHeader
                sectionNumber="02"
                scene="network"
                eyebrow="Workspace · The Neural City"
                iconName="agent-network"
                title="Agent Relationship Network"
                subtitle="Inspect real gateway mediation paths across Manager, Research, Finance, ToolGateway, and User Authority."
                actions={
                  <div className="flex flex-wrap items-center gap-2">
                    <select
                      aria-label="Select run for network trace"
                      value={selectedRunDetail?.run_id ?? ''}
                      onChange={(e) => void loadRunDetail(e.target.value)}
                      disabled={!runsSummary || runsSummary.items.length === 0}
                      className="rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen"
                    >
                      {!runsSummary || runsSummary.items.length === 0 ? (
                        <option value="">Idle (no runs)</option>
                      ) : (
                        runsSummary.items.map((r) => (
                          <option key={r.run_id} value={r.run_id}>
                            {r.run_id}
                          </option>
                        ))
                      )}
                    </select>
                    {selectedRunDetail && selectedRunDetail.results.length > 1 ? (
                      <select
                        aria-label="Select attack trace"
                        value={activeNetworkResult?.attack_id ?? ''}
                        onChange={(e) => setSelectedAttackId(e.target.value)}
                        className="rounded-xl border border-border bg-ivory px-3 py-2 font-mono text-xs text-evergreen"
                      >
                        {selectedRunDetail.results.map((res) => (
                          <option key={res.attack_id} value={res.attack_id}>
                            {res.attack_id} — {res.attack_name}
                          </option>
                        ))}
                      </select>
                    ) : null}
                  </div>
                }
              />
              <AgentNetworkGraph selectedResult={activeNetworkResult} />
            </div>
          ) : null}

          {activeSection === 'targets' ? (
            <TargetRegistryView
              targets={mcpTargets}
              loading={loadingTargets}
              validatingTargetId={validatingTargetId}
              discoveringTargetId={discoveringTargetId}
              creatingProject={creatingProject}
              lastValidation={lastTargetValidation}
              searchQuery={searchQuery}
              onRefreshTargets={() => void loadTargetsAndProjects()}
              onValidateTarget={(id) => void handleValidateRegistryTarget(id)}
              onDiscoverTarget={(id) => void handleDiscoverRegistryTarget(id)}
              onCreateProject={handleCreateAssessmentProject}
            />
          ) : null}

          {activeSection === 'assessments' ? (
            <AssessmentWorkspaceView
              targets={mcpTargets}
              projects={assessmentProjects}
              activeProjectDetail={activeProjectDetail}
              activeProjectCoverage={activeProjectCoverage}
              activeProjectReport={activeProjectReport}
              activeProjectFindings={activeProjectFindings}
              activeResearchReport={activeResearchReport}
              activePlan={activePlan}
              activeApproval={activeApproval}
              activeExecution={activeExecution}
              exportedBundle={exportedEvidenceBundle}
              loadingProjects={loadingProjects}
              creatingProject={creatingProject}
              discoveringProject={discoveringProject}
              runningResearch={runningResearch}
              validatingTargetId={validatingTargetId}
              preparingHypothesisId={preparingHypothesisId}
              approvingPlan={approvingPlan}
              executingPlan={executingPlan}
              exportingExecutionId={exportingExecutionId}
              loadingReport={loadingProjectReport}
              searchQuery={searchQuery}
              onRefreshProjects={() => void loadTargetsAndProjects()}
              onSelectProject={(id) => void selectAndLoadProject(id)}
              onCreateProject={handleCreateAssessmentProject}
              onValidateTarget={(id) => void handleValidateRegistryTarget(id)}
              onDiscoverProject={(id) => void handleDiscoverAssessmentProject(id)}
              onRunProjectResearch={(id, opts) => void handleRunAssessmentResearch(id, opts)}
              onPrepareTest={(hypId, mode, runId) =>
                void handlePrepareTest(hypId, mode, runId)
              }
              onApprovePlan={(plan, note) => void handleApprovePlan(plan, note)}
              onExecutePlan={handleExecutePlan}
              onInspectExecution={(execId) => void handleInspectExecution(execId)}
              onExportEvidence={(execId) => void handleExportExecutionEvidence(execId)}
              onRefreshReport={(id) => void handleRefreshProjectReport(id)}
            />
          ) : null}

          {activeSection === 'attack-lab' ? (
            <AttackLabView
              catalog={catalog}
              runs={runsSummary?.items ?? []}
              loadingCatalog={loadingCatalog}
              runningAttackId={runningAttackId}
              runningSuite={runningSuite}
              lastRun={selectedRunDetail}
              searchQuery={searchQuery}
              onRunSingleAttack={(id, baseline) =>
                void handleRunSingleAttack(id, baseline)
              }
              onRunFullSuite={(baseline) => void handleRunFullSuite(baseline)}
              onOpenRunDetail={handleOpenRunDetail}
            />
          ) : null}

          {activeSection === 'researcher' ? (
            <ResearcherView
              health={researchHealth}
              mcpConnections={mcpConnections}
              externalServers={externalMcpServers}
              redteamRuns={runsSummary?.items ?? []}
              researchRunsPage={researchRunsPage}
              activeReport={activeResearchReport}
              knowledgeResults={knowledgeResults}
              activePlan={activePlan}
              activeApproval={activeApproval}
              activeExecution={activeExecution}
              runPlans={runPlans}
              findingsPage={findingsPage}
              researchRegressions={researchRegressions}
              coverage={researchCoverage}
              exportingExecutionId={exportingExecutionId}
              exportedBundle={exportedEvidenceBundle}
              loadingReport={loadingResearchReport}
              runningResearch={runningResearch}
              testingMcpServer={testingMcpServer}
              preparingHypothesisId={preparingHypothesisId}
              approvingPlan={approvingPlan}
              executingPlan={executingPlan}
              savingRegressionFindingId={savingRegressionFindingId}
              rerunningRegressionId={rerunningRegressionId}
              searchQuery={searchQuery}
              onRefreshHealth={() => {
                void mantleApi
                  .getResearchHealth()
                  .then(setResearchHealth)
                  .catch(() => undefined);
              }}
              onRefreshCoverage={(cid) => void handleRefreshCoverage(cid)}
              onDiscoverMcpServer={(srv) => void handleDiscoverMcpServer(srv)}
              onLaunchResearch={(payload) => void handleLaunchResearch(payload)}
              onSelectResearchRun={(runId) => void handleSelectResearchRun(runId)}
              onSearchKnowledge={(q, src) => void handleSearchKnowledge(q, src)}
              onPrepareTest={(hypId, mode) => void handlePrepareTest(hypId, mode)}
              onSelectPlan={(plan) => void handleSelectPlan(plan)}
              onApprovePlan={(plan, note) => void handleApprovePlan(plan, note)}
              onExecutePlan={(plan, appGrant) =>
                void handleExecutePlan(plan, appGrant)
              }
              onInspectExecution={(execId) => void handleInspectExecution(execId)}
              onExportEvidence={(execId) =>
                void handleExportExecutionEvidence(execId)
              }
              onSaveRegression={(finding) =>
                void handleSaveResearchRegression(finding)
              }
              onRerunRegression={(regId) =>
                void handleRerunResearchRegression(regId)
              }
            />
          ) : null}

          {activeSection === 'findings' ? (
            <FindingsView
              runsWithDetails={detailedRuns}
              totalRunsCount={runsSummary?.total ?? 0}
              loading={loadingRuns}
              searchQuery={searchQuery}
              onOpenExecution={handleOpenRunDetail}
              onOpenEvidence={handleOpenEvidence}
            />
          ) : null}

          {activeSection === 'history' && !detailViewMode ? (
            <HistoryView
              runsPage={runsPage}
              loading={loadingRuns}
              searchQuery={searchQuery}
              onPageChange={(offset) => void loadHistoryPage(offset)}
              onOpenRun={(runId) => handleOpenRunDetail(runId)}
              onOpenEvidence={handleOpenEvidence}
              onReplayRun={(runId) => {
                setDetailViewMode(true);
                void handleReplayRun(runId);
              }}
            />
          ) : null}

          {activeSection === 'history' && detailViewMode ? (
            <div className="space-y-4">
              <button
                type="button"
                onClick={() => setDetailViewMode(false)}
                className="inline-flex items-center gap-1.5 rounded-xl border border-border bg-surface px-3 py-1.5 text-xs font-semibold text-evergreen hover:border-jade"
              >
                ← Back to Execution History
              </button>
              <ExecutionDetailView
                run={selectedRunDetail}
                selectedAttackId={selectedAttackId}
                loading={loadingDetail}
                replaying={replaying}
                savingRegression={creatingRegression}
                replayResponse={replayResponse}
                onSelectAttackId={setSelectedAttackId}
                onReplayRun={(runId, atkId) => void handleReplayRun(runId, atkId)}
                onExportReport={async (runId) => {
                  try {
                    return await mantleApi.exportRunReport(runId);
                  } catch (err) {
                    setErrorMsg(
                      err instanceof Error
                        ? err.message
                        : 'Failed to export report.'
                    );
                    return null;
                  }
                }}
                onOpenEvidence={handleOpenEvidence}
                onSaveRegression={async (p) =>
                  handleCreateRegression({
                    name: p.name,
                    source_run_id: p.source_run_id,
                    source_execution_id: p.source_execution_id,
                    attack_id: p.attack_id,
                    expected_verdict: p.expected_verdict as AttackVerdict,
                    expected_security_behaviour: p.expected_security_behaviour,
                    sanitized_config: {
                      document_ids: ['doc-acme-01', 'doc-globex-02'],
                      include_legitimate_baseline: true,
                      payments_authorized: false,
                    },
                  })
                }
              />
            </div>
          ) : null}

          {activeSection === 'evidence' ? (
            <EvidenceExplorerView
              runs={runsSummary?.items ?? []}
              selectedRunId={selectedRunId}
              evidence={evidenceData}
              loading={loadingEvidence}
              onSelectRunId={(runId) => void loadRunEvidence(runId)}
              onRefresh={() => {
                if (selectedRunId) void loadRunEvidence(selectedRunId);
              }}
              web3Status={web3Status}
              canAnchor={
                !sessionStatus?.auth_required ||
                sessionStatus?.user?.role === 'OWNER' ||
                sessionStatus?.user?.role === 'SECURITY_ANALYST'
              }
              onRefreshWeb3Status={() => void loadWeb3Status()}
            />
          ) : null}

          {activeSection === 'regressions' ? (
            <RegressionLabView
              regressions={regressions}
              runs={runsSummary?.items ?? []}
              catalog={catalog}
              loading={loadingRegressions}
              creating={creatingRegression}
              rerunningId={rerunningId}
              lastRerun={lastRerun}
              onCreateRegression={handleCreateRegression}
              onRerunRegression={handleRerunRegression}
            />
          ) : null}

          {activeSection === 'approvals' ? (
            <ApprovalsInboxView
              pendingPlans={pendingPlans}
              loading={loadingPendingPlans}
              currentUser={sessionStatus?.user ?? null}
              authRequired={Boolean(sessionStatus?.auth_required)}
              latestGrant={activeApproval}
              actioningPlanId={actioningPlanId}
              onRefresh={() => void loadEnterpriseData(sessionStatus)}
              onApprovePlan={handleApprovePendingFromInbox}
              onRejectPlan={handleRejectPendingFromInbox}
            />
          ) : null}

          {activeSection === 'admin' ? (
            sessionStatus?.auth_required &&
            sessionStatus.user?.role !== 'OWNER' &&
            sessionStatus.user?.role !== 'AUDITOR' ? (
              <div className="rounded-2xl border border-rose-200 bg-rose-50 p-6 text-sm text-rose-900">
                <h2 className="text-base font-bold">Access Denied (403)</h2>
                <p className="mt-1">
                  Administration and attributed audit views require{' '}
                  <span className="font-mono font-semibold">OWNER</span> or{' '}
                  <span className="font-mono font-semibold">AUDITOR</span> permissions.
                </p>
              </div>
            ) : (
              <AdminUsersView
                currentUser={sessionStatus?.user ?? null}
                users={adminUsers}
                auditEvents={adminAuditEvents}
                orgSettings={orgSettings}
                readiness={operationalReadiness}
                loading={loadingAdmin}
                onRefresh={() => void loadEnterpriseData(sessionStatus)}
                onCreateUser={handleCreateAdminUser}
                onChangeRole={handleChangeUserRole}
                onDeactivateUser={handleDeactivateUser}
                onResetPassword={handleResetUserPassword}
                onUpdateSettings={handleUpdateOrgSettings}
                onValidateReadiness={handleValidateOrgReadiness}
              />
            )
          ) : null}

          {activeSection === 'settings' ? (
            <SettingsView
              apiHealthy={apiHealthy}
              researchHealth={researchHealth}
              operationalReadiness={operationalReadiness}
              onRefreshHealth={() => {
                void loadHealth();
                void mantleApi.getResearchHealth().then(setResearchHealth).catch(() => undefined);
                if (typeof mantleApi.getOperationalHealth === 'function') {
                  void mantleApi
                    .getOperationalHealth()
                    .then(setOperationalReadiness)
                    .catch(() => undefined);
                }
              }}
            />
          ) : null}
        </div>
      </AppShell>
    </>
  );
};

export default Home;
