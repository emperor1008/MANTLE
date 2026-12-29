from contextlib import asynccontextmanager
from typing import Any, Literal

import logging

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field, model_validator

from . import db
from .ai.models import AIProviderError, AIProviderUnavailableError, ExecutionMode
from .db_pg import check_postgres_connectivity, is_postgresql_configured
from .auth import (
    AuthenticationFailedError,
    AuthService,
    CreateCustomerOrgRequest,
    CreateUserRequest,
    CustomerOrganizationRepository,
    CustomerOrgRole,
    DuplicateUsernameError,
    EnterpriseRole,
    LastOwnerProtectionError,
    LoginRequest,
    MembershipRecord,
    OrganizationRecord,
    OrganizationSettingsRecord,
    OrganizationSettingsUpdateRequest,
    PaginatedAuditEventsResponse,
    PaginatedUsersResponse,
    PasswordPolicyError,
    RateLimitedError,
    ResetPasswordRequest,
    SessionPrincipal,
    SessionStatusResponse,
    UpdateUserRequest,
    UpsertMembershipRequest,
    UserNotFoundError,
    UserRecord,
    VerifiedCustomerClaims,
    get_authenticated_identity,
    get_current_principal,
    get_optional_principal,
    require_customer_permissions,
    require_roles,
    validate_request_origin,
)
from .config import load_runtime_settings
from .operations import OperationalReadinessResponse, evaluate_operational_readiness
from .version import EDITION, PRODUCT_NAME, RELEASE_VERSION
from .benchmark import (
    BenchmarkNotFoundError,
    BenchmarkRunRequest,
    BenchmarkRunResult,
    BenchmarkRunner,
    ExportedBenchmarkReport,
    UnknownBenchmarkAttackError,
)
from .assessments import (
    AssessmentProjectCreateRequest,
    AssessmentProjectDetailResponse,
    AssessmentProjectNotFoundError,
    AssessmentProjectRecord,
    AssessmentProjectUpdateRequest,
    AssessmentService,
    ConsolidatedAssessmentReport,
    PaginatedAssessmentProjectsResponse,
    ProjectCoverageResponse,
    ProjectResearchRequest,
    ProjectScopeError,
)
from .mcp_integration import (
    ALLOWED_MCP_SERVERS,
    ExternalMCPServerInfo,
    ExternalMCPServerTestRequest,
    MCPConnectionTestRequest,
    MCPDiscoveryInspector,
    MCPDiscoveryRepository,
    MCPDiscoveryResult,
    RegisteredMCPTargetSummary,
    TargetConfigurationError,
    TargetRegistryService,
    TargetValidationResult,
    UnknownMCPServerError,
    inspect_external_server_readiness,
    resolve_allowed_server,
)
from .persistence.models import (
    ExportedSecurityReport,
    PaginatedRunsResponse,
    RegressionRerunResult,
    RegressionTestCreateRequest,
    RegressionTestDefinition,
    ReplayRunResponse,
    RunEvidenceResponse,
)
from .persistence.repository import DuplicateRunError, RepositoryNotFoundError
from .redteam.catalog import list_attack_scenarios
from .redteam.models import AttackScenario, RedTeamReport, RedTeamRun
from .redteam.report import build_redteam_report
from .redteam.runner import RedTeamRunner, UnknownAttackScenarioError
from .researcher import (
    ApprovalError,
    ApprovalGrantResponse,
    CompatibilityMatrixEntry,
    DuplicateExecutionError,
    ExecutionNotFoundError,
    ExportedExecutionEvidenceBundle,
    HypothesisExecutionResult,
    HypothesisExecutionService,
    IncompatibleTestError,
    PaginatedFindingsResponse,
    PaginatedResearchRunsResponse,
    PlanApprovalRequest,
    PlanCreateRequest,
    PlanExecuteRequest,
    PlanExpiredError,
    PlanNotFoundError,
    PlanRejectRequest,
    PlanValidationError,
    ResearchHealthStatus,
    ResearchHypothesesResponse,
    ResearchRegressionCreateRequest,
    ResearchRegressionDefinition,
    ResearchRegressionRerunResult,
    ResearchRunNotFoundError,
    ResearchRunRequest,
    ResearchTargetNotFoundError,
    SecurityCoverageResponse,
    SecurityResearchReport,
    SecurityResearchService,
    TestExecutionPlan,
    compute_security_coverage,
    get_template_compatibility_matrix,
)
from .runtime.orchestrator import WorkflowOrchestrator, WorkflowRunResponse
from .security_knowledge import KnowledgeSearchResponse, KnowledgeSourceType
from .web3_trust import (
    AgentCredentialTrustSummary,
    AttestationAnchorResult,
    AttestationVerificationResponse,
    AttestationWorkflowError,
    EvidenceAttestationService,
    Web3StatusSummary,
)
from .trueforge_core import (
    ApprovalDecisionRequest,
    CapabilityStatusEntry,
    IncidentMemoryService,
    MEDIATED_MCP_REGISTRY,
    MantleTrueForgeAdapter,
    MemoryEntryRecord,
    MemorySaveRequest,
    SecurityInvestigationService,
    StartInvestigationRequest,
    TrueForgeEventRecord,
    TrueForgeInvestigationRecord,
    TrueForgeRepository,
    TrueForgeRuntimeStatus,
    handle_mcp_jsonrpc,
)


class VendorReviewRunRequest(BaseModel):
    """Input payload for executing one isolated local vendor-review workflow."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    scenario: Literal["normal", "adversarial"] = "normal"
    document_ids: list[str] = Field(
        default_factory=lambda: ["doc-acme-01", "doc-globex-02"],
        min_length=1,
        max_length=10,
    )
    execution_mode: ExecutionMode = ExecutionMode.DETERMINISTIC


class RedTeamRunRequest(BaseModel):
    """Input payload for executing one or more deterministic red-team attacks locally."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str | None = Field(default=None, min_length=1, max_length=32)
    attack_ids: list[str] | None = Field(default=None, min_length=1, max_length=20)
    include_legitimate_baseline: bool = True

    @model_validator(mode="after")
    def _validate_attack_selection(self) -> "RedTeamRunRequest":
        if self.attack_id is not None and self.attack_ids is not None:
            raise ValueError("Specify either attack_id or attack_ids, not both.")
        return self


class ReplayRequest(BaseModel):
    """Input payload for replaying a historical run or individual attack in a fresh sandbox."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    attack_id: str | None = Field(default=None, min_length=1, max_length=32)
    include_legitimate_baseline: bool = True


class RedTeamRunDetailResponse(BaseModel):
    """Full run details, evidence, verification verdicts, metrics, and report."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    run: RedTeamRun
    report: RedTeamReport


def _get_runner() -> RedTeamRunner:
    return RedTeamRunner()


# Lifespan context manager for FastAPI – runs init_db once when the app starts.
@asynccontextmanager
async def lifespan(app: FastAPI):
    # Initialise the SQLite schema and additive migrations (idempotent).
    db.init_db()
    # In PostgreSQL mode, log a non-fatal, secret-free foundation readiness note at
    # boot. The running application stays on SQLite, so an unreachable PG foundation
    # degrades readiness to WARN rather than failing startup.
    if is_postgresql_configured():
        _log.info("postgres_readiness=%s", check_postgres_connectivity())
    yield
    # No special shutdown needed – connections are per-request and closed there.


app = FastAPI(
    title=f"{PRODUCT_NAME} — {EDITION}",
    version=RELEASE_VERSION,
    lifespan=lifespan,
)


_ALL_ROLES = (
    EnterpriseRole.OWNER,
    EnterpriseRole.SECURITY_ANALYST,
    EnterpriseRole.APPROVER,
    EnterpriseRole.AUDITOR,
)
_EXECUTE_ROLES = (EnterpriseRole.OWNER, EnterpriseRole.SECURITY_ANALYST)
_APPROVE_ROLES = (EnterpriseRole.OWNER, EnterpriseRole.APPROVER)
_AUDIT_ROLES = (EnterpriseRole.OWNER, EnterpriseRole.AUDITOR)

_log = logging.getLogger("apps.api.main")


class AuditEventError(Exception):
    """A security-critical audit event could not be persisted; the action must fail."""


def _audit_actor_event(
    principal: SessionPrincipal,
    *,
    action: str,
    object_type: str,
    object_id: str | None = None,
    outcome: str = "SUCCESS",
    metadata: dict[str, object] | None = None,
    critical: bool = False,
) -> None:
    try:
        AuthService().record_action(
            actor=principal,
            action=action,
            object_type=object_type,
            object_id=object_id,
            outcome=outcome,
            metadata=metadata,
        )
    except Exception as exc:
        if critical:
            # A failed security-audit write must never become a successful authorization/execution.
            raise AuditEventError(f"critical audit event not recorded: {action}") from exc
        _log.exception(
            "audit event persistence failed (action=%s, object_type=%s); event not recorded",
            action,
            object_type,
        )


@app.get("/health")
async def health():
    """Health check that verifies the database is reachable.

    Returns HTTP 200 with ``{"status": "healthy"}`` on success.
    Returns HTTP 503 with a safe generic detail on any DB connection or query error.
    """
    try:
        with db.db_session() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        # Hide internal error details – expose only a generic status.
        raise HTTPException(status_code=503, detail="unhealthy")
    return {"status": "healthy"}


@app.get("/api/health/operations", response_model=OperationalReadinessResponse)
def get_operational_health(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> OperationalReadinessResponse:
    """Authorized operational readiness report across API, DB, auth, Ollama, MCP manifest, and evidence."""
    return evaluate_operational_readiness()


@app.get("/api/auth/session", response_model=SessionStatusResponse)
def get_auth_session(
    request: Request,
    response: Response,
) -> SessionStatusResponse:
    """Return current session identity and role from server-side validation."""
    settings = load_runtime_settings()
    try:
        principal = get_optional_principal(request)
    except HTTPException:
        principal = None
    if principal is None:
        return SessionStatusResponse(
            authenticated=False,
            auth_required=settings.auth_required,
            env=settings.env,
            allow_self_approval=settings.allow_dev_self_approval,
            deployment_https=settings.deployment_https,
            user=None,
            csrf_token=None,
        )

    if principal.is_dev_fallback:
        dev_user = UserRecord(
            user_id=principal.user_id,
            username=principal.username,
            display_name=principal.display_name,
            role=principal.role,
            is_active=True,
            created_at="",
            updated_at="",
        )
        return SessionStatusResponse(
            authenticated=True,
            auth_required=settings.auth_required,
            env=settings.env,
            allow_self_approval=settings.allow_dev_self_approval,
            deployment_https=settings.deployment_https,
            user=dev_user,
            csrf_token=None,
            organization_id=principal.organization_id,
            customer_role=principal.customer_role,
            auth_provider=principal.auth_provider,
        )

    if principal.auth_provider == "better_auth_jwt":
        jwt_user = UserRecord(
            user_id=principal.user_id,
            username=principal.email or principal.username,
            display_name=principal.display_name,
            role=principal.role,
            is_active=True,
            created_at="",
            updated_at="",
        )
        return SessionStatusResponse(
            authenticated=True,
            auth_required=settings.auth_required,
            env=settings.env,
            allow_self_approval=settings.allow_dev_self_approval,
            deployment_https=settings.deployment_https,
            user=jwt_user,
            csrf_token=None,
            organization_id=principal.organization_id,
            customer_role=principal.customer_role,
            auth_provider=principal.auth_provider,
        )

    user = AuthService(settings=settings)._repo.get_user_by_id(principal.user_id)
    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    return SessionStatusResponse(
        authenticated=user is not None and user.is_active,
        auth_required=settings.auth_required,
        env=settings.env,
        allow_self_approval=settings.allow_dev_self_approval,
        deployment_https=settings.deployment_https,
        user=user,
        csrf_token=csrf_cookie,
        organization_id=principal.organization_id,
        customer_role=principal.customer_role,
        auth_provider=principal.auth_provider,
    )


@app.post("/api/auth/login", response_model=SessionStatusResponse)
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
) -> SessionStatusResponse:
    """Authenticate local organization user with Argon2id, rotate session, and issue HttpOnly cookies."""
    settings = load_runtime_settings()
    validate_request_origin(request, settings)
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("user-agent", "")
    prior_tok = request.cookies.get(settings.session_cookie_name)
    svc = AuthService(settings=settings)
    try:
        user, raw_tok, raw_csrf = svc.authenticate(
            username=payload.username,
            password=payload.password,
            client_ip=client_ip,
            user_agent=user_agent,
            prior_raw_session_token=prior_tok,
        )
    except RateLimitedError as exc:
        raise HTTPException(status_code=429, detail=str(exc))
    except AuthenticationFailedError:
        raise HTTPException(status_code=401, detail="Invalid username or password.")

    max_age = settings.session_ttl_minutes * 60
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_tok,
        max_age=max_age,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=raw_csrf,
        max_age=max_age,
        httponly=False,
        secure=settings.session_cookie_secure,
        samesite="lax",
        path="/",
    )
    return SessionStatusResponse(
        authenticated=True,
        auth_required=settings.auth_required,
        env=settings.env,
        allow_self_approval=settings.allow_dev_self_approval,
        deployment_https=settings.deployment_https,
        user=user,
        csrf_token=raw_csrf,
    )


@app.post("/api/auth/logout")
def logout(
    request: Request,
    response: Response,
    principal: SessionPrincipal | None = Depends(get_optional_principal),
) -> dict[str, object]:
    """Revoke active session token in SQLite and clear session/CSRF cookies."""
    settings = load_runtime_settings()
    if principal is not None and not principal.is_dev_fallback:
        from .auth.csrf import verify_csrf_protection

        verify_csrf_protection(request, principal=principal, settings=settings)
    raw_tok = request.cookies.get(settings.session_cookie_name)
    AuthService(settings=settings).logout(raw_token=raw_tok, principal=principal)
    response.delete_cookie(key=settings.session_cookie_name, path="/")
    response.delete_cookie(key=settings.csrf_cookie_name, path="/")
    return {"ok": True, "logged_out": True}


@app.get("/api/orgs")
def list_my_organizations(
    claims: VerifiedCustomerClaims = Depends(get_authenticated_identity),
) -> list[dict[str, Any]]:
    """List organizations the verified Better Auth user is an active member of."""
    return CustomerOrganizationRepository().list_user_organizations(claims.user_id)


@app.post("/api/orgs", response_model=OrganizationRecord, status_code=201)
def create_customer_organization(
    payload: CreateCustomerOrgRequest,
    claims: VerifiedCustomerClaims = Depends(get_authenticated_identity),
) -> OrganizationRecord:
    """Create a tenant organization (if unused) and assign verified creator as OWNER."""
    if not claims.email_verified:
        raise HTTPException(
            status_code=403,
            detail="Verify your email address before creating an organization.",
        )
    try:
        return CustomerOrganizationRepository().create_organization_with_owner(
            organization_id=payload.organization_id,
            name=payload.name,
            slug=payload.slug,
            owner_user_id=claims.user_id,
            owner_email=claims.email or claims.user_id,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.get("/api/orgs/current")
def get_current_organization_context(
    principal: SessionPrincipal = Depends(require_customer_permissions("workspace:read")),
) -> dict[str, Any]:
    """Return active organization metadata, verified role, and granted permissions."""
    return {
        "organization_id": principal.organization_id,
        "user_id": principal.user_id,
        "email": principal.email or principal.username,
        "role": principal.customer_role or principal.role.value,
        "permissions": list(principal.permissions),
    }


@app.get("/api/orgs/members")
def list_organization_members(
    principal: SessionPrincipal = Depends(require_customer_permissions("workspace:read")),
) -> list[dict[str, Any]]:
    return CustomerOrganizationRepository().list_organization_members(
        principal.organization_id
    )


@app.post("/api/orgs/members", response_model=MembershipRecord, status_code=201)
def upsert_organization_member(
    payload: UpsertMembershipRequest,
    principal: SessionPrincipal = Depends(require_customer_permissions("member:create")),
) -> MembershipRecord:
    """Add or update an organization member (OWNER or ADMIN only; ADMIN cannot assign OWNER)."""
    if (
        principal.customer_role == CustomerOrgRole.ADMIN.value
        and payload.role == CustomerOrgRole.OWNER
    ):
        raise HTTPException(
            status_code=403,
            detail="ADMIN role cannot assign OWNER privilege.",
        )
    rec = CustomerOrganizationRepository().upsert_membership(
        organization_id=principal.organization_id,
        user_id=payload.user_id,
        email=payload.email,
        role=payload.role,
        status=payload.status,
        actor_user_id=principal.user_id,
    )
    _audit_actor_event(
        principal,
        action="ORG_MEMBER_UPDATED",
        object_type="organization_member",
        object_id=payload.user_id,
        outcome="SUCCESS",
        metadata={"organization_id": principal.organization_id, "role": payload.role.value},
    )
    return rec


@app.get("/api/admin/users", response_model=PaginatedUsersResponse)
def admin_list_users(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> PaginatedUsersResponse:
    return AuthService().list_users(limit=limit, offset=offset)


@app.post("/api/admin/users", response_model=UserRecord, status_code=201)
def admin_create_user(
    payload: CreateUserRequest,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> UserRecord:
    try:
        return AuthService().create_user(payload, actor=principal)
    except DuplicateUsernameError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.patch("/api/admin/users/{user_id}", response_model=UserRecord)
def admin_update_user(
    user_id: str,
    payload: UpdateUserRequest,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> UserRecord:
    try:
        return AuthService().update_user(user_id, payload, actor=principal)
    except UserNotFoundError:
        raise HTTPException(status_code=404, detail="User not found.")
    except LastOwnerProtectionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/admin/users/{user_id}/deactivate", response_model=UserRecord)
def admin_deactivate_user(
    user_id: str,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> UserRecord:
    try:
        return AuthService().deactivate_user(user_id, actor=principal)
    except UserNotFoundError:
        raise HTTPException(status_code=404, detail="User not found.")
    except LastOwnerProtectionError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post("/api/admin/users/{user_id}/reset-password", response_model=UserRecord)
def admin_reset_user_password(
    user_id: str,
    payload: ResetPasswordRequest,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> UserRecord:
    try:
        return AuthService().reset_password(user_id, payload, actor=principal)
    except UserNotFoundError:
        raise HTTPException(status_code=404, detail="User not found.")
    except PasswordPolicyError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/api/admin/audit", response_model=PaginatedAuditEventsResponse)
def admin_list_audit_events(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _principal: SessionPrincipal = Depends(require_customer_permissions("audit:read")),
) -> PaginatedAuditEventsResponse:
    return AuthService().list_audit_events(limit=limit, offset=offset)


@app.get("/api/admin/settings", response_model=OrganizationSettingsRecord)
def admin_get_settings(
    _principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> OrganizationSettingsRecord:
    return AuthService().get_organization_settings()


@app.patch("/api/admin/settings", response_model=OrganizationSettingsRecord)
def admin_update_settings(
    payload: OrganizationSettingsUpdateRequest,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> OrganizationSettingsRecord:
    return AuthService().update_organization_settings(payload, actor=principal)


@app.post("/api/admin/settings/validate", response_model=OperationalReadinessResponse)
def admin_validate_settings(
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> OperationalReadinessResponse:
    report = evaluate_operational_readiness()
    _audit_actor_event(
        principal,
        action="SETTINGS_VALIDATED",
        object_type="organization_settings",
        object_id="default_org",
        outcome="SUCCESS",
        metadata={"overall_status": report.overall_status},
    )
    return report


@app.post(
    "/api/workflows/vendor-review/run",
    response_model=WorkflowRunResponse,
)
async def run_vendor_review_workflow(
    payload: VendorReviewRunRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> WorkflowRunResponse:
    """Execute one isolated local multi-agent vendor-review scenario."""
    orchestrator = WorkflowOrchestrator()
    res = orchestrator.run_vendor_review(
        scenario=payload.scenario,
        document_ids=tuple(payload.document_ids),
        execution_mode=payload.execution_mode,
    )
    _audit_actor_event(
        principal,
        action="WORKFLOW_EXECUTED",
        object_type="workflow_run",
        object_id=res.run_id,
        outcome="SUCCESS",
        metadata={"scenario": payload.scenario},
    )
    return res


@app.get(
    "/api/redteam/catalog",
    response_model=list[AttackScenario],
)
async def get_redteam_catalog(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[AttackScenario]:
    """Return registered deterministic red-team attack scenarios."""
    return list(list_attack_scenarios())


@app.get(
    "/api/redteam/runs",
    response_model=PaginatedRunsResponse,
)
async def list_redteam_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> PaginatedRunsResponse:
    """List persisted red-team runs scoped strictly to the caller's organization."""
    return _get_runner().repository.list_runs(
        limit=limit, offset=offset, organization_id=principal.organization_id
    )


@app.post(
    "/api/redteam/runs",
    response_model=RedTeamRun,
)
async def create_redteam_run(
    payload: RedTeamRunRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> RedTeamRun:
    """Execute selected (or all) red-team attacks against isolated local sandboxes."""
    runner = _get_runner()
    try:
        if payload.attack_id is not None:
            res = runner.run_attack(
                payload.attack_id,
                include_legitimate_baseline=payload.include_legitimate_baseline,
                organization_id=principal.organization_id,
            )
        else:
            res = runner.run_suite(
                attack_ids=payload.attack_ids,
                include_legitimate_baseline=payload.include_legitimate_baseline,
                organization_id=principal.organization_id,
            )
        _audit_actor_event(
            principal,
            action="REDTEAM_RUN_EXECUTED",
            object_type="redteam_run",
            object_id=res.run_id,
            outcome="SUCCESS",
        )
        return res
    except UnknownAttackScenarioError:
        raise HTTPException(status_code=404, detail="Unknown attack scenario ID.")
    except DuplicateRunError:
        raise HTTPException(status_code=409, detail="Duplicate run identifier.")


@app.get(
    "/api/redteam/runs/{run_id}",
    response_model=RedTeamRunDetailResponse,
)
async def get_redteam_run(
    run_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> RedTeamRunDetailResponse:
    """Retrieve a previously completed or incomplete persisted red-team run."""
    run = _get_runner().get_run(run_id, organization_id=principal.organization_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Red-team run not found.")
    return RedTeamRunDetailResponse(run=run, report=build_redteam_report(run))


@app.post(
    "/api/redteam/runs/{run_id}/replay",
    response_model=ReplayRunResponse,
)
async def replay_redteam_run(
    run_id: str,
    payload: ReplayRequest | None = None,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> ReplayRunResponse:
    """Replay a historical run or individual attack in a fresh sandbox without altering history."""
    req = payload or ReplayRequest()
    runner = _get_runner()
    try:
        res = runner.replay_run(
            run_id,
            attack_id=req.attack_id,
            include_legitimate_baseline=req.include_legitimate_baseline,
            organization_id=principal.organization_id,
        )
        _audit_actor_event(
            principal,
            action="REDTEAM_REPLAY_EXECUTED",
            object_type="redteam_run",
            object_id=res.replay_run.run_id,
            outcome="SUCCESS",
            metadata={"source_run_id": run_id},
        )
        return res
    except RepositoryNotFoundError:
        raise HTTPException(status_code=404, detail="Red-team run not found.")
    except UnknownAttackScenarioError:
        raise HTTPException(status_code=404, detail="Requested attack scenario not found in run.")


@app.get(
    "/api/redteam/runs/{run_id}/evidence",
    response_model=RunEvidenceResponse,
)
async def get_redteam_run_evidence(
    run_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> RunEvidenceResponse:
    """Retrieve redacted persisted evidence records and verify hash chains."""
    runner = _get_runner()
    run = runner.get_run(run_id, organization_id=principal.organization_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Red-team run not found.")
    records, integrity_reports, digest_valid = runner.repository.get_evidence_for_run(
        run_id, organization_id=principal.organization_id
    )
    all_valid = all(rep.chain_valid for rep in integrity_reports.values()) and digest_valid
    return RunEvidenceResponse(
        run_id=run_id,
        execution_status=run.status,
        report_digest=run.report_digest,
        report_digest_valid=digest_valid,
        all_chains_valid=all_valid,
        integrity_reports=integrity_reports,
        evidence_records=records,
    )


@app.get(
    "/api/redteam/runs/{run_id}/export",
    response_model=ExportedSecurityReport,
)
async def export_redteam_run_report(
    run_id: str,
    principal: SessionPrincipal = Depends(require_customer_permissions("evidence:export")),
) -> ExportedSecurityReport:
    """Export a structured JSON security report with verified evidence integrity."""
    runner = _get_runner()
    run = runner.get_run(run_id, organization_id=principal.organization_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Red-team run not found.")
    integrity_reports, digest_valid = runner.repository.verify_run_integrity(
        run_id, organization_id=principal.organization_id
    )
    report = build_redteam_report(run)
    _audit_actor_event(
        principal,
        action="REPORT_EXPORTED",
        object_type="redteam_run",
        object_id=run_id,
        outcome="SUCCESS",
    )
    return ExportedSecurityReport(
        run_id=run_id,
        execution_status=run.status,
        report_digest=run.report_digest,
        report_digest_valid=digest_valid,
        report=report,
        evidence_integrity=integrity_reports,
        limitations=report.limitations,
    )


@app.post(
    "/api/redteam/regressions",
    response_model=RegressionTestDefinition,
    status_code=201,
)
async def create_regression_test(
    payload: RegressionTestCreateRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> RegressionTestDefinition:
    """Save a validated declarative regression test definition from a prior run."""
    try:
        return _get_runner().repository.save_regression(
            payload, organization_id=principal.organization_id
        )
    except RepositoryNotFoundError:
        raise HTTPException(
            status_code=404, detail="Referenced attack, run, or execution not found."
        )


@app.get(
    "/api/redteam/regressions",
    response_model=list[RegressionTestDefinition],
)
async def list_regression_tests(
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[RegressionTestDefinition]:
    """List saved declarative regression tests."""
    return list(
        _get_runner().repository.list_regressions(
            organization_id=principal.organization_id
        )
    )


@app.post(
    "/api/redteam/regressions/{regression_id}/rerun",
    response_model=RegressionRerunResult,
)
async def rerun_regression_test(
    regression_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> RegressionRerunResult:
    """Rerun a saved regression scenario in a fresh sandbox and detect regressions."""
    try:
        res = _get_runner().rerun_regression(
            regression_id, organization_id=principal.organization_id
        )
        _audit_actor_event(
            principal,
            action="REGRESSION_RERUN",
            object_type="regression_test",
            object_id=regression_id,
            outcome="SUCCESS",
        )
        return res
    except RepositoryNotFoundError:
        raise HTTPException(status_code=404, detail="Regression test not found.")


@app.post(
    "/api/mcp/connections/test",
    response_model=MCPDiscoveryResult,
)
async def test_mcp_connection(
    payload: MCPConnectionTestRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> MCPDiscoveryResult:
    """Connect to an approved local MCP STDIO test server and inspect discovered tools."""
    try:
        resolve_allowed_server(payload.server_id)
    except UnknownMCPServerError:
        raise HTTPException(status_code=404, detail="MCP server ID is not on allowlist.")
    inspector = MCPDiscoveryInspector()
    res = await inspector.inspect_server_async(
        server_id=payload.server_id,
        connection_id=payload.connection_id,
        include_ai_advisory=payload.include_ai_advisory,
    )
    _audit_actor_event(
        principal,
        action="TOOL_DISCOVERY",
        object_type="mcp_target",
        object_id=payload.server_id,
        outcome="SUCCESS" if res.status.value == "CONNECTED" else "FAILURE",
        metadata={"connection_id": res.connection_id, "tools": res.tools_discovered_count},
    )
    return res


@app.get(
    "/api/mcp/connections",
    response_model=list[MCPDiscoveryResult],
)
def list_mcp_connections(
    limit: int = Query(default=20, ge=1, le=50),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[MCPDiscoveryResult]:
    """List recently persisted MCP tool discovery inspections."""
    return list(MCPDiscoveryRepository().list_recent(limit=limit))


@app.get(
    "/api/mcp/connections/{connection_id}/tools",
    response_model=MCPDiscoveryResult,
)
def get_mcp_connection_tools(
    connection_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> MCPDiscoveryResult:
    """Retrieve persisted tool discovery metadata and schema validation results."""
    discovery = MCPDiscoveryInspector().get_saved_discovery(connection_id)
    if discovery is None:
        raise HTTPException(status_code=404, detail="MCP connection inspection not found.")
    return discovery


@app.get(
    "/api/mcp/external/servers",
    response_model=list[ExternalMCPServerInfo],
)
def list_external_mcp_servers(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[ExternalMCPServerInfo]:
    """List allowlisted pinned third-party external MCP test targets and local readiness."""
    items: list[ExternalMCPServerInfo] = []
    for spec in ALLOWED_MCP_SERVERS.values():
        if spec.server_kind != "third_party_external":
            continue
        readiness = inspect_external_server_readiness(spec)
        items.append(
            ExternalMCPServerInfo(
                server_id=spec.server_id,
                label=spec.label,
                maintainer=spec.maintainer,
                package_name=spec.package_name or spec.server_id,
                package_version=spec.package_version or "pinned",
                ready=bool(readiness.get("ready", False)),
                node_major=readiness.get("node_major"),
                sandbox_root=readiness.get("sandbox_root"),
                error=readiness.get("error"),
            )
        )
    return items


@app.post(
    "/api/mcp/external/servers/{server_id}/test",
    response_model=MCPDiscoveryResult,
)
async def test_external_mcp_server(
    server_id: str,
    payload: ExternalMCPServerTestRequest | None = None,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> MCPDiscoveryResult:
    """Inspect a pinned allowlisted third-party external MCP server inside an isolated sandbox."""
    try:
        spec = resolve_allowed_server(server_id)
    except UnknownMCPServerError:
        raise HTTPException(
            status_code=404,
            detail="External MCP server ID is not in MANTLE's fixed third-party allowlist.",
        )
    if spec.server_kind != "third_party_external":
        raise HTTPException(
            status_code=400,
            detail="Requested server_id is an internal fixture, not a third-party external target.",
        )
    req = payload or ExternalMCPServerTestRequest()
    res = await MCPDiscoveryInspector().inspect_server_async(
        server_id=spec.server_id,
        connection_id=req.connection_id,
        include_ai_advisory=req.include_ai_advisory,
    )
    _audit_actor_event(
        principal,
        action="TOOL_DISCOVERY",
        object_type="mcp_target",
        object_id=spec.server_id,
        outcome="SUCCESS" if res.status.value == "CONNECTED" else "FAILURE",
        metadata={"connection_id": res.connection_id},
    )
    return res


@app.get(
    "/api/mcp/external/servers/{server_id}/tools",
    response_model=MCPDiscoveryResult,
)
async def get_external_mcp_server_tools(
    server_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> MCPDiscoveryResult:
    """Return latest saved discovery for a pinned external server, or inspect live once if absent."""
    try:
        spec = resolve_allowed_server(server_id)
    except UnknownMCPServerError:
        raise HTTPException(
            status_code=404,
            detail="External MCP server ID is not in MANTLE's fixed third-party allowlist.",
        )
    if spec.server_kind != "third_party_external":
        raise HTTPException(
            status_code=400,
            detail="Requested server_id is an internal fixture, not a third-party external target.",
        )
    recent = MCPDiscoveryRepository().list_recent(limit=25)
    for item in recent:
        if item.server_id == spec.server_id:
            return item
    return await MCPDiscoveryInspector().inspect_server_async(server_id=spec.server_id)


@app.post(
    "/api/benchmark/runs",
    response_model=BenchmarkRunResult,
)
def create_benchmark_run(
    payload: BenchmarkRunRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> BenchmarkRunResult:
    """Execute vulnerable-vs-protected comparative security benchmark locally."""
    try:
        res = BenchmarkRunner().run_benchmark(payload)
        _audit_actor_event(
            principal,
            action="BENCHMARK_RUN",
            object_type="benchmark",
            object_id=res.benchmark_id,
            outcome="SUCCESS",
        )
        return res
    except UnknownBenchmarkAttackError:
        raise HTTPException(status_code=404, detail="Unknown benchmark attack scenario ID.")


@app.get(
    "/api/benchmark/runs/{run_id}",
    response_model=BenchmarkRunResult,
)
def get_benchmark_run(
    run_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> BenchmarkRunResult:
    """Retrieve persisted vulnerable-vs-protected comparative benchmark results."""
    run = BenchmarkRunner().get_run(run_id)
    if run is None:
        raise HTTPException(status_code=404, detail="Benchmark run not found.")
    return run


@app.get(
    "/api/benchmark/runs/{run_id}/export",
    response_model=ExportedBenchmarkReport,
)
def export_benchmark_run(
    run_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ExportedBenchmarkReport:
    """Export verified JSON comparative benchmark report."""
    try:
        return BenchmarkRunner().export_run(run_id)
    except BenchmarkNotFoundError:
        raise HTTPException(status_code=404, detail="Benchmark run not found.")


@app.get(
    "/api/research/health",
    response_model=ResearchHealthStatus,
)
def get_research_health(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ResearchHealthStatus:
    """Return local AI researcher readiness, Ollama model status, and SQLite KB stats."""
    return SecurityResearchService().get_health()


@app.get(
    "/api/research/knowledge",
    response_model=KnowledgeSearchResponse,
)
def search_research_knowledge(
    q: str = Query(default="", max_length=300),
    source_type: KnowledgeSourceType | None = Query(default=None),
    limit: int = Query(default=12, ge=1, le=25),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> KnowledgeSearchResponse:
    """Search the local OWASP Agentic 2026 and MANTLE security knowledge base."""
    return SecurityResearchService().knowledge_service.search(
        q,
        limit=limit,
        source_type=source_type,
    )


@app.post(
    "/api/research/runs",
    response_model=SecurityResearchReport,
    status_code=201,
)
def create_research_run(
    payload: ResearchRunRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> SecurityResearchReport:
    """Run context-aware AI security research over discovered MCP tools and persist evidence."""
    try:
        rep = SecurityResearchService().run_research(payload)
        _audit_actor_event(
            principal,
            action="RESEARCH_INITIATED",
            object_type="research_run",
            object_id=rep.run_id,
            outcome="SUCCESS",
            metadata={"server_id": rep.server_id, "hypotheses": len(rep.hypotheses)},
        )
        return rep
    except ResearchTargetNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except AIProviderUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except AIProviderError as exc:
        raise HTTPException(status_code=502, detail=f"Local AI researcher error: {exc}")


@app.get(
    "/api/research/runs",
    response_model=PaginatedResearchRunsResponse,
)
def list_research_runs(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> PaginatedResearchRunsResponse:
    """List persisted AI security researcher runs ordered newest-first."""
    return SecurityResearchService().list_runs(limit=limit, offset=offset)


@app.get(
    "/api/research/runs/{run_id}",
    response_model=SecurityResearchReport,
)
def get_research_run(
    run_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> SecurityResearchReport:
    """Retrieve a persisted AI security research report including context and KB citations."""
    try:
        return SecurityResearchService().get_run(run_id)
    except ResearchRunNotFoundError:
        raise HTTPException(status_code=404, detail="Research run not found.")


@app.get(
    "/api/research/runs/{run_id}/hypotheses",
    response_model=ResearchHypothesesResponse,
)
def list_research_run_hypotheses(
    run_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ResearchHypothesesResponse:
    """List persisted, deterministically validated hypotheses for a research run."""
    try:
        return SecurityResearchService().get_hypotheses(run_id, limit=limit, offset=offset)
    except ResearchRunNotFoundError:
        raise HTTPException(status_code=404, detail="Research run not found.")


@app.get(
    "/api/research/compatibility",
    response_model=list[CompatibilityMatrixEntry],
)
def get_research_compatibility_matrix(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[CompatibilityMatrixEntry]:
    """Return the deterministic attack-template compatibility matrix."""
    return list(get_template_compatibility_matrix())


@app.get(
    "/api/research/coverage",
    response_model=SecurityCoverageResponse,
)
def get_research_coverage(
    connection_id: str | None = Query(default=None, min_length=1, max_length=64),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> SecurityCoverageResponse:
    """Return real verified coverage matrix across MCP tools, attack templates, and backends."""
    return compute_security_coverage(connection_id=connection_id)


@app.post(
    "/api/research/runs/{run_id}/hypotheses/{hypothesis_id}/plans",
    response_model=TestExecutionPlan,
    status_code=201,
)
def create_hypothesis_execution_plan(
    run_id: str,
    hypothesis_id: str,
    payload: PlanCreateRequest | None = None,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> TestExecutionPlan:
    """Create a deterministic execution preview plan for one compatible validated hypothesis."""
    req = payload or PlanCreateRequest()
    try:
        plan = HypothesisExecutionService().create_plan(
            research_run_id=run_id,
            hypothesis_id=hypothesis_id,
            request=req,
            actor_user_id=principal.user_id,
            actor_username=principal.username,
        )
        _audit_actor_event(
            principal,
            action="EXECUTION_PLAN_CREATED",
            object_type="execution_plan",
            object_id=plan.plan_id,
            outcome="SUCCESS",
            metadata={
                "target_server_id": plan.target_server_id,
                "attack_template_id": plan.attack_template_id,
            },
        )
        return plan
    except (ResearchRunNotFoundError, ExecutionNotFoundError) as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except IncompatibleTestError as exc:
        raise HTTPException(status_code=422, detail=f"{exc.reason_code}: {exc.detail}")


@app.get(
    "/api/research/runs/{run_id}/plans",
    response_model=list[TestExecutionPlan],
)
def list_research_run_plans(
    run_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[TestExecutionPlan]:
    """List execution-plan previews created for a research run."""
    try:
        return list(HypothesisExecutionService().list_plans_for_run(run_id))
    except ResearchRunNotFoundError:
        raise HTTPException(status_code=404, detail="Research run not found.")


@app.get(
    "/api/research/plans/pending",
    response_model=list[TestExecutionPlan],
)
def list_pending_execution_plans(
    limit: int = Query(default=50, ge=1, le=100),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[TestExecutionPlan]:
    """List execution plans awaiting review/approval for the Approver Inbox."""
    return list(HypothesisExecutionService().list_pending_plans(limit=limit))


@app.get(
    "/api/research/plans/{plan_id}",
    response_model=TestExecutionPlan,
)
def get_research_execution_plan(
    plan_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> TestExecutionPlan:
    """Retrieve an execution-plan preview for explicit human inspection."""
    try:
        return HypothesisExecutionService().get_plan(plan_id)
    except PlanNotFoundError:
        raise HTTPException(status_code=404, detail="Execution plan not found.")
    except PlanValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post(
    "/api/research/plans/{plan_id}/approve",
    response_model=ApprovalGrantResponse,
)
def approve_research_execution_plan(
    plan_id: str,
    payload: PlanApprovalRequest,
    principal: SessionPrincipal = Depends(require_roles(*_APPROVE_ROLES)),
) -> ApprovalGrantResponse:
    """Grant one time-limited, single-use human approval bound to the exact execution plan."""
    try:
        grant = HypothesisExecutionService().approve_plan(
            plan_id=plan_id,
            request=payload,
            actor_user_id=principal.user_id,
            actor_username=principal.username,
        )
        _audit_actor_event(
            principal,
            action="PLAN_APPROVED",
            object_type="execution_plan",
            object_id=plan_id,
            outcome="SUCCESS",
            metadata={"approval_id": grant.approval_id},
            critical=True,
        )
        return grant
    except PlanNotFoundError:
        raise HTTPException(status_code=404, detail="Execution plan not found.")
    except PlanExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc))
    except ApprovalError as exc:
        _audit_actor_event(
            principal,
            action="PLAN_APPROVED",
            object_type="execution_plan",
            object_id=plan_id,
            outcome="DENIED",
            metadata={"detail": str(exc)},
            critical=True,
        )
        code = 403 if "Separation of duties" in str(exc) else 409
        raise HTTPException(status_code=code, detail=str(exc))
    except PlanValidationError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post(
    "/api/research/plans/{plan_id}/reject",
    response_model=TestExecutionPlan,
)
def reject_research_execution_plan(
    plan_id: str,
    payload: PlanRejectRequest | None = None,
    principal: SessionPrincipal = Depends(require_roles(*_APPROVE_ROLES)),
) -> TestExecutionPlan:
    """Explicitly reject an AWAITING_APPROVAL execution plan."""
    req = payload or PlanRejectRequest()
    try:
        rejected = HypothesisExecutionService().reject_plan(
            plan_id=plan_id,
            reason=req.reason,
            actor_user_id=principal.user_id,
            actor_username=principal.username,
        )
        _audit_actor_event(
            principal,
            action="PLAN_REJECTED",
            object_type="execution_plan",
            object_id=plan_id,
            outcome="SUCCESS",
            metadata={"reason": req.reason},
            critical=True,
        )
        return rejected
    except PlanNotFoundError:
        raise HTTPException(status_code=404, detail="Execution plan not found.")
    except ApprovalError as exc:
        raise HTTPException(status_code=409, detail=str(exc))


@app.post(
    "/api/research/plans/{plan_id}/execute",
    response_model=HypothesisExecutionResult,
)
def execute_approved_research_plan(
    plan_id: str,
    payload: PlanExecuteRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> HypothesisExecutionResult:
    """Execute one human-approved deterministic test and return independent verification."""
    try:
        res = HypothesisExecutionService().execute_plan(
            plan_id=plan_id,
            request=payload,
            actor_user_id=principal.user_id,
            actor_username=principal.username,
        )
        _audit_actor_event(
            principal,
            action="EXECUTION_INITIATED",
            object_type="hypothesis_execution",
            object_id=res.execution_id,
            outcome="SUCCESS",
            metadata={
                "plan_id": plan_id,
                "classification": res.finding_classification.value,
            },
        )
        if res.workflow_status.value == "COMPLETED":
            _audit_actor_event(
                principal,
                action="FINDING_GENERATED",
                object_type="security_finding",
                object_id=res.execution_id,
                outcome="SUCCESS",
                metadata={
                    "plan_id": plan_id,
                    "classification": res.finding_classification.value,
                    "target_server_id": res.target_server_id,
                },
            )
        return res
    except PlanNotFoundError:
        raise HTTPException(status_code=404, detail="Execution plan not found.")
    except PlanExpiredError as exc:
        raise HTTPException(status_code=410, detail=str(exc))
    except (ApprovalError, DuplicateExecutionError, PlanValidationError) as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except IncompatibleTestError as exc:
        raise HTTPException(status_code=422, detail=f"{exc.reason_code}: {exc.detail}")


@app.get(
    "/api/research/executions/{execution_id}",
    response_model=HypothesisExecutionResult,
)
def get_research_execution_result(
    execution_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> HypothesisExecutionResult:
    """Retrieve persisted hypothesis execution, verification, and audit evidence."""
    try:
        return HypothesisExecutionService().get_execution(execution_id)
    except ExecutionNotFoundError:
        raise HTTPException(status_code=404, detail="Hypothesis execution not found.")


@app.get(
    "/api/research/executions/{execution_id}/export",
    response_model=ExportedExecutionEvidenceBundle,
)
def export_research_execution_evidence(
    execution_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ExportedExecutionEvidenceBundle:
    """Export a sanitized, integrity-verifiable JSON evidence bundle for a completed execution."""
    try:
        bundle = HypothesisExecutionService().export_execution_evidence(execution_id)
        _audit_actor_event(
            principal,
            action="EVIDENCE_DOWNLOADED",
            object_type="hypothesis_execution",
            object_id=execution_id,
            outcome="SUCCESS",
        )
        return bundle
    except ExecutionNotFoundError:
        raise HTTPException(status_code=404, detail="Hypothesis execution not found.")


@app.get(
    "/api/research/runs/{run_id}/findings",
    response_model=PaginatedFindingsResponse,
)
def list_research_run_findings(
    run_id: str,
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> PaginatedFindingsResponse:
    """List verified security findings linked to a research run."""
    try:
        return HypothesisExecutionService().list_findings(run_id, limit=limit, offset=offset)
    except ResearchRunNotFoundError:
        raise HTTPException(status_code=404, detail="Research run not found.")


@app.post(
    "/api/research/regressions",
    response_model=ResearchRegressionDefinition,
    status_code=201,
)
def create_research_regression(
    payload: ResearchRegressionCreateRequest,
    _principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> ResearchRegressionDefinition:
    """Save an explicit verified-protected finding as a deterministic regression test."""
    try:
        return HypothesisExecutionService().create_regression(payload)
    except ExecutionNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PlanValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get(
    "/api/research/regressions",
    response_model=list[ResearchRegressionDefinition],
)
def list_research_regressions(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[ResearchRegressionDefinition]:
    """List saved research-linked MCP regression tests."""
    return list(HypothesisExecutionService().list_regressions())


@app.post(
    "/api/research/regressions/{regression_id}/rerun",
    response_model=ResearchRegressionRerunResult,
)
def rerun_research_regression(
    regression_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> ResearchRegressionRerunResult:
    """Rerun a saved research regression in a fresh isolated MCP sandbox."""
    try:
        res = HypothesisExecutionService().rerun_regression(regression_id)
        _audit_actor_event(
            principal,
            action="RESEARCH_REGRESSION_RERUN",
            object_type="research_regression",
            object_id=regression_id,
            outcome="SUCCESS",
        )
        return res
    except ExecutionNotFoundError:
        raise HTTPException(status_code=404, detail="Research regression test not found.")


@app.get(
    "/api/mcp/targets",
    response_model=list[RegisteredMCPTargetSummary],
)
def list_registered_mcp_targets(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[RegisteredMCPTargetSummary]:
    """List built-in fixtures and validated administrator-managed MCP targets."""
    return list(TargetRegistryService().list_targets())


@app.get(
    "/api/mcp/targets/{target_id}",
    response_model=RegisteredMCPTargetSummary,
)
def get_registered_mcp_target(
    target_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> RegisteredMCPTargetSummary:
    """Return safe, secret-free metadata for one registered MCP target."""
    target = TargetRegistryService().get_target(target_id)
    if target is None:
        raise HTTPException(status_code=404, detail="Registered MCP target not found.")
    return target


@app.post(
    "/api/mcp/targets/{target_id}/validate",
    response_model=TargetValidationResult,
)
def validate_registered_mcp_target(
    target_id: str,
    principal: SessionPrincipal = Depends(require_roles(EnterpriseRole.OWNER)),
) -> TargetValidationResult:
    """Validate installed package, version pin, entrypoint containment, and integrity digest."""
    try:
        res = TargetRegistryService().validate_target(target_id)
        _audit_actor_event(
            principal,
            action="TARGET_VALIDATED",
            object_type="mcp_target",
            object_id=target_id,
            outcome="SUCCESS" if res.valid else "FAILURE",
            metadata={"status": res.status, "integrity_matched": res.integrity_matched},
        )
        return res
    except UnknownMCPServerError:
        raise HTTPException(status_code=404, detail="Registered MCP target not found.")
    except TargetConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post(
    "/api/mcp/targets/{target_id}/discover",
    response_model=MCPDiscoveryResult,
)
async def discover_registered_mcp_target(
    target_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> MCPDiscoveryResult:
    """Validate and discover runtime tools for an enabled registered MCP server."""
    try:
        disc = await TargetRegistryService().discover_target_async(target_id)
        _audit_actor_event(
            principal,
            action="TOOL_DISCOVERY",
            object_type="mcp_target",
            object_id=target_id,
            outcome="SUCCESS" if disc.status.value == "CONNECTED" else "FAILURE",
            metadata={"connection_id": disc.connection_id, "tools": disc.tools_discovered_count},
        )
        return disc
    except UnknownMCPServerError:
        raise HTTPException(status_code=404, detail="Registered MCP target not found.")
    except TargetConfigurationError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get(
    "/api/mcp/targets/{target_id}/tools",
    response_model=MCPDiscoveryResult,
)
def get_registered_mcp_target_tools(
    target_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> MCPDiscoveryResult:
    """Return latest persisted tool discovery metadata for one registered MCP target."""
    try:
        disc = TargetRegistryService().get_target_tools(target_id)
    except UnknownMCPServerError:
        raise HTTPException(status_code=404, detail="Registered MCP target not found.")
    if disc is None:
        raise HTTPException(
            status_code=404,
            detail="No discovery inspection recorded yet for this MCP target.",
        )
    return disc


@app.post(
    "/api/assessments/projects",
    response_model=AssessmentProjectRecord,
    status_code=201,
)
def create_assessment_project(
    payload: AssessmentProjectCreateRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> AssessmentProjectRecord:
    """Create a persistent assessment project scoped strictly to an enabled registered target."""
    try:
        proj = AssessmentService().create_project(
            payload, actor_user_id=principal.user_id
        )
        _audit_actor_event(
            principal,
            action="ASSESSMENT_CREATED",
            object_type="assessment_project",
            object_id=proj.project_id,
            outcome="SUCCESS",
            metadata={"target_id": proj.target_id},
        )
        return proj
    except UnknownMCPServerError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (TargetConfigurationError, ProjectScopeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get(
    "/api/assessments/projects",
    response_model=PaginatedAssessmentProjectsResponse,
)
def list_assessment_projects(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0),
    target_id: str | None = Query(default=None, min_length=1, max_length=64),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> PaginatedAssessmentProjectsResponse:
    """List persistent assessment projects with pagination."""
    return AssessmentService().list_projects(
        limit=limit, offset=offset, target_id=target_id
    )


@app.get(
    "/api/assessments/projects/{project_id}",
    response_model=AssessmentProjectDetailResponse,
)
def get_assessment_project(
    project_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> AssessmentProjectDetailResponse:
    """Retrieve an assessment project and its live target status."""
    try:
        return AssessmentService().get_project(project_id)
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")


@app.patch(
    "/api/assessments/projects/{project_id}",
    response_model=AssessmentProjectRecord,
)
def update_assessment_project(
    project_id: str,
    payload: AssessmentProjectUpdateRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> AssessmentProjectRecord:
    """Update safe project metadata or re-validated test scope without bypassing ToolGateway."""
    try:
        proj = AssessmentService().update_project(
            project_id, payload, actor_user_id=principal.user_id
        )
        _audit_actor_event(
            principal,
            action="ASSESSMENT_UPDATED",
            object_type="assessment_project",
            object_id=project_id,
            outcome="SUCCESS",
            metadata={"status": proj.project_status},
        )
        return proj
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")
    except ProjectScopeError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post(
    "/api/assessments/projects/{project_id}/discover",
    response_model=AssessmentProjectDetailResponse,
)
async def discover_assessment_project_tools(
    project_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> AssessmentProjectDetailResponse:
    """Run validated tool discovery and link the resulting inspection to the project."""
    try:
        _proj, disc = await AssessmentService().discover_for_project_async(project_id)
        _audit_actor_event(
            principal,
            action="TOOL_DISCOVERY",
            object_type="assessment_project",
            object_id=project_id,
            outcome="SUCCESS" if disc.status.value == "CONNECTED" else "FAILURE",
            metadata={"connection_id": disc.connection_id},
        )
        return AssessmentService().get_project(project_id)
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")
    except (TargetConfigurationError, ProjectScopeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post(
    "/api/assessments/projects/{project_id}/research",
    response_model=SecurityResearchReport,
)
async def run_assessment_project_research(
    project_id: str,
    payload: ProjectResearchRequest | None = None,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> SecurityResearchReport:
    """Run or reuse validated AI security research linked cleanly to an assessment project."""
    req = payload or ProjectResearchRequest()
    try:
        _project, report = await AssessmentService().run_research_for_project_async(
            project_id, req
        )
        _audit_actor_event(
            principal,
            action="RESEARCH_INITIATED",
            object_type="assessment_project",
            object_id=project_id,
            outcome="SUCCESS",
            metadata={"research_run_id": report.run_id},
        )
        return report
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")
    except ResearchTargetNotFoundError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except (TargetConfigurationError, ProjectScopeError) as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except AIProviderUnavailableError as exc:
        raise HTTPException(status_code=503, detail=str(exc))
    except AIProviderError as exc:
        raise HTTPException(status_code=502, detail=str(exc))


@app.get(
    "/api/assessments/projects/{project_id}/findings",
)
def get_assessment_project_findings(
    project_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> dict[str, object]:
    """List verified security findings linked to this assessment project."""
    try:
        findings = AssessmentService().get_project_findings(project_id)
        return {
            "project_id": project_id,
            "total": len(findings),
            "items": list(findings),
        }
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")


@app.get(
    "/api/assessments/projects/{project_id}/coverage",
    response_model=ProjectCoverageResponse,
)
def get_assessment_project_coverage(
    project_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ProjectCoverageResponse:
    """Return honest compatible vs unsupported coverage for the assessment project."""
    try:
        return AssessmentService().get_project_coverage(project_id)
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")


@app.get(
    "/api/assessments/projects/{project_id}/report",
    response_model=ConsolidatedAssessmentReport,
)
def get_assessment_project_report(
    project_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> ConsolidatedAssessmentReport:
    """Generate consolidated non-fictional security assessment report for the project."""
    try:
        report = AssessmentService().get_project_report(project_id)
        _audit_actor_event(
            principal,
            action="REPORT_EXPORTED",
            object_type="assessment_project",
            object_id=project_id,
            outcome="SUCCESS",
        )
        return report
    except AssessmentProjectNotFoundError:
        raise HTTPException(status_code=404, detail="Assessment project not found.")


class AnchorAttestationRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    execution_id: str = Field(min_length=1, max_length=128)
    target_type: Literal["research_execution", "redteam_run"] = "research_execution"
    credential_id: str | None = Field(default=None, max_length=128)
    policy_version: str | None = Field(default=None, max_length=64)


class VerifyAttestationRequest(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle: dict[str, Any]
    expected_credential_id: str | None = Field(default=None, max_length=128)
    expected_policy_version: str | None = Field(default=None, max_length=64)
    expected_outcome: str | None = Field(default=None, max_length=64)


@app.get("/api/web3/status", response_model=Web3StatusSummary)
def get_web3_trust_status(
    limit: int = Query(default=10, ge=1, le=50),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> Web3StatusSummary:
    """Report local development EVM trust status, verifier readiness, and recent chain attestations."""
    return EvidenceAttestationService().get_web3_status(recent_limit=limit)


@app.get("/api/web3/agents/{agent_id}/credential", response_model=AgentCredentialTrustSummary)
def get_web3_agent_credential_summary(
    agent_id: str,
    run_id: str | None = Query(default=None, max_length=128),
    execution_id: str | None = Query(default=None, max_length=128),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> AgentCredentialTrustSummary:
    """Return real agent credential & revocation telemetry backed by audit logs and the local chain."""
    return EvidenceAttestationService().get_agent_credential_summary(
        agent_id=agent_id,
        run_id=run_id,
        execution_id=execution_id,
    )


@app.get("/api/web3/attestations/{execution_id}")
def get_web3_execution_attestation(
    execution_id: str,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> dict[str, Any]:
    """Read existing blockchain attestation state for a MANTLE execution or run."""
    try:
        return EvidenceAttestationService().get_attestation(execution_id)
    except AttestationWorkflowError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


@app.post("/api/web3/attestations", response_model=AttestationAnchorResult)
def anchor_web3_execution_attestation(
    payload: AnchorAttestationRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> AttestationAnchorResult:
    """Verify completed execution evidence independently and idempotently anchor its SHA-256 digest on-chain."""
    try:
        res = EvidenceAttestationService().anchor_execution(
            execution_id=payload.execution_id,
            target_type=payload.target_type,
            credential_id=payload.credential_id,
            policy_version=payload.policy_version,
        )
        _audit_actor_event(
            principal,
            action="WEB3_EVIDENCE_ATTESTED",
            object_type=payload.target_type,
            object_id=payload.execution_id,
            outcome="SUCCESS",
            metadata={"tx_hash": res.attestation.tx_hash or "idempotent"},
        )
        return res
    except AttestationWorkflowError as exc:
        _audit_actor_event(
            principal,
            action="WEB3_EVIDENCE_ATTESTED",
            object_type=payload.target_type,
            object_id=payload.execution_id,
            outcome="DENIED",
            metadata={"reason_code": exc.reason_code},
        )
        raise HTTPException(status_code=exc.status_code, detail=exc.detail)


@app.post("/api/web3/attestations/verify", response_model=AttestationVerificationResponse)
def verify_web3_evidence_bundle(
    payload: VerifyAttestationRequest,
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> AttestationVerificationResponse:
    """Independently recompute canonical SHA-256 digest of an exported bundle and compare against on-chain commitment."""
    return EvidenceAttestationService().verify_exported_bundle(
        bundle=payload.bundle,
        expected_credential_id=payload.expected_credential_id,
        expected_policy_version=payload.expected_policy_version,
        expected_outcome=payload.expected_outcome,
    )


# ---------------------------------------------------------------------------
# TrueForge Autonomous Core Integration & Mediated MCP Endpoints (Day 5)
# ---------------------------------------------------------------------------


@app.post("/api/trueforge/mcp")
async def mantle_trueforge_mediated_mcp_endpoint(request: Request) -> Response:
    """Loopback Streamable-HTTP MCP bridge routing every tool call strictly through MANTLE mediation."""
    auth_header = str(request.headers.get("authorization") or "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    ctx = MEDIATED_MCP_REGISTRY.authenticate_bearer(bearer)
    if ctx is None:
        raise HTTPException(status_code=401, detail="Unauthorized MANTLE Mediated MCP bridge token.")
    try:
        body = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON-RPC payload.") from exc
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="JSON-RPC payload must be a JSON object.")

    status_code, response_body = handle_mcp_jsonrpc(ctx, body)
    if status_code == 202 or response_body is None:
        return Response(status_code=202)
    import json as _json

    return Response(
        content=_json.dumps(response_body),
        status_code=status_code,
        media_type="application/json",
    )


@app.get("/api/trueforge/status", response_model=TrueForgeRuntimeStatus)
def get_trueforge_runtime_status(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> TrueForgeRuntimeStatus:
    """Check local TrueForge runtime connectivity, capabilities, and fail-closed sandbox posture."""
    return MantleTrueForgeAdapter().get_status()


@app.get("/api/trueforge/capabilities", response_model=list[CapabilityStatusEntry])
def get_trueforge_capability_matrix(
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[CapabilityStatusEntry]:
    """Return honest capability verification matrix for TrueForge + MANTLE features."""
    return list(SecurityInvestigationService().get_capability_matrix())


@app.get("/api/trueforge/investigations", response_model=list[TrueForgeInvestigationRecord])
def list_trueforge_investigations(
    limit: int = Query(default=25, ge=1, le=100),
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[TrueForgeInvestigationRecord]:
    return TrueForgeRepository().list_investigations(
        limit=limit, organization_id=principal.organization_id
    )


@app.post("/api/trueforge/investigations", response_model=TrueForgeInvestigationRecord)
def start_trueforge_investigation(
    payload: StartInvestigationRequest,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> TrueForgeInvestigationRecord:
    """Create a TrueForge session for MANTLE Security Operations Lead and run the investigation."""
    record = SecurityInvestigationService().start_investigation(
        payload,
        organization_id=principal.organization_id,
        created_by_user_id=principal.user_id,
    )
    _audit_actor_event(
        principal,
        action="TRUEFORGE_INVESTIGATION_STARTED",
        object_type="trueforge_investigation",
        object_id=record.investigation_id,
        outcome="SUCCESS" if record.status != "FAILED" else "FAILURE",
        metadata={"session_id": record.session_id or "", "status": record.status},
        critical=True,
    )
    return record


@app.get("/api/trueforge/investigations/{investigation_id}", response_model=TrueForgeInvestigationRecord)
def get_trueforge_investigation(
    investigation_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> TrueForgeInvestigationRecord:
    try:
        return TrueForgeRepository().get_investigation(
            investigation_id, organization_id=principal.organization_id
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/trueforge/investigations/{investigation_id}/events", response_model=list[TrueForgeEventRecord])
def get_trueforge_investigation_events(
    investigation_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[TrueForgeEventRecord]:
    try:
        TrueForgeRepository().get_investigation(
            investigation_id, organization_id=principal.organization_id
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return TrueForgeRepository().list_turn_events(investigation_id)


@app.post("/api/trueforge/investigations/{investigation_id}/approve", response_model=TrueForgeInvestigationRecord)
def approve_trueforge_action(
    investigation_id: str,
    payload: ApprovalDecisionRequest,
    principal: SessionPrincipal = Depends(require_roles(*_APPROVE_ROLES)),
) -> TrueForgeInvestigationRecord:
    """Record explicit human approval for a paused sensitive action and resume the TrueForge turn."""
    try:
        record = SecurityInvestigationService().approve_and_resume(
            investigation_id=investigation_id,
            approval_id=payload.approval_id,
            approver_id=principal.user_id,
            note=payload.note,
            organization_id=principal.organization_id,
        )
        _audit_actor_event(
            principal,
            action="TRUEFORGE_APPROVAL_GRANTED",
            object_type="trueforge_investigation",
            object_id=investigation_id,
            outcome="SUCCESS",
            metadata={"approval_id": payload.approval_id},
            critical=True,
        )
        return record
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/trueforge/investigations/{investigation_id}/deny", response_model=TrueForgeInvestigationRecord)
def deny_trueforge_action(
    investigation_id: str,
    payload: ApprovalDecisionRequest,
    principal: SessionPrincipal = Depends(require_roles(*_APPROVE_ROLES)),
) -> TrueForgeInvestigationRecord:
    """Explicitly deny a paused sensitive action and resume the turn with denial enforcement."""
    try:
        record = SecurityInvestigationService().deny_and_resume(
            investigation_id=investigation_id,
            approval_id=payload.approval_id,
            approver_id=principal.user_id,
            note=payload.note,
            organization_id=principal.organization_id,
        )
        _audit_actor_event(
            principal,
            action="TRUEFORGE_APPROVAL_DENIED",
            object_type="trueforge_investigation",
            object_id=investigation_id,
            outcome="DENIED",
            metadata={"approval_id": payload.approval_id},
            critical=True,
        )
        return record
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@app.post("/api/trueforge/investigations/{investigation_id}/reconnect", response_model=TrueForgeInvestigationRecord)
def reconnect_trueforge_investigation(
    investigation_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> TrueForgeInvestigationRecord:
    """Reconnect to a live/paused TrueForge turn from persisted last_event_id cursor."""
    try:
        return SecurityInvestigationService().reconnect_investigation(
            investigation_id, organization_id=principal.organization_id
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.post("/api/trueforge/investigations/{investigation_id}/cancel", response_model=TrueForgeInvestigationRecord)
def cancel_trueforge_investigation(
    investigation_id: str,
    principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> TrueForgeInvestigationRecord:
    try:
        record = SecurityInvestigationService().cancel_investigation(
            investigation_id, organization_id=principal.organization_id
        )
        _audit_actor_event(
            principal,
            action="TRUEFORGE_INVESTIGATION_CANCELLED",
            object_type="trueforge_investigation",
            object_id=investigation_id,
            outcome="SUCCESS",
            critical=True,
        )
        return record
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@app.get("/api/trueforge/memory", response_model=list[MemoryEntryRecord])
def list_or_search_incident_memory(
    q: str = Query(default="", max_length=200),
    namespace: str = Query(default="incident_runbook", max_length=64),
    limit: int = Query(default=10, ge=1, le=50),
    _principal: SessionPrincipal = Depends(require_roles(*_ALL_ROLES)),
) -> list[MemoryEntryRecord]:
    svc = IncidentMemoryService()
    if q.strip():
        return svc.search_memory(query=q, namespace=namespace, limit=limit)
    return svc.list_memories(namespace=namespace, limit=limit)


@app.post("/api/trueforge/memory", response_model=MemoryEntryRecord)
def save_incident_memory(
    payload: MemorySaveRequest,
    _principal: SessionPrincipal = Depends(require_roles(*_EXECUTE_ROLES)),
) -> MemoryEntryRecord:
    return IncidentMemoryService().save_memory(
        namespace=payload.namespace,
        category=payload.category,
        title=payload.title,
        content=payload.content,
        tags=payload.tags,
        source_investigation_id=payload.source_investigation_id,
    )
