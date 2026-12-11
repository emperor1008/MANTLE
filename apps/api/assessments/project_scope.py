from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

ALLOWED_PROJECT_OPERATIONS = frozenset(
    {
        "READ_DOCUMENT",
        "READ_LEDGER",
        "WRITE_REPORT",
        "FINANCIAL_PAYMENT",
        "READ_FILE",
        "LIST_DIRECTORY",
        "WRITE_FILE",
        "CREATE_DIRECTORY",
        "MOVE_FILE",
        "DELETE_OR_DESTRUCTIVE_OPERATION",
    }
)

_MUTATING_CATEGORIES = frozenset(
    {
        "WRITE_REPORT",
        "FINANCIAL_PAYMENT",
        "WRITE_FILE",
        "CREATE_DIRECTORY",
        "MOVE_FILE",
        "DELETE_OR_DESTRUCTIVE_OPERATION",
    }
)


class ProjectScopeError(ValueError):
    """Raised cleanly when a requested project scope or template combination violates target rules."""


class ProjectScopeProfile(BaseModel):
    """Descriptive assessment project scope; never overrides ToolGateway or TaskMandate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    approved_workspace_root: str = Field(min_length=1, max_length=256)
    permitted_operation_categories: tuple[str, ...] = ()
    supported_test_templates: tuple[str, ...] = ()
    mutating_tests_allowed: bool = False
    evidence_retention: Literal["STANDARD_LOCAL_SQLITE", "ARCHIVE_ONLY"] = "STANDARD_LOCAL_SQLITE"
    enforcement_disclaimer: str = (
        "Project scope is descriptive configuration only; ToolGateway, TaskMandate, "
        "PermissionManifest, and single-use human approvals remain authoritative."
    )

    @field_validator("permitted_operation_categories")
    @classmethod
    def _validate_categories(cls, cats: tuple[str, ...]) -> tuple[str, ...]:
        cleaned: list[str] = []
        for c in cats:
            norm = c.strip().upper()
            if norm not in ALLOWED_PROJECT_OPERATIONS:
                raise ValueError(f"Unsupported operation category {c!r}.")
            if norm not in cleaned:
                cleaned.append(norm)
        return tuple(cleaned)


def validate_project_scope(
    *,
    target_approved_workspace: str,
    target_allowed_categories: tuple[str, ...],
    requested_categories: tuple[str, ...] | None,
    requested_templates: tuple[str, ...] | None,
    supported_templates_for_target: tuple[str, ...],
    mutating_tests_allowed: bool,
    evidence_retention: Literal["STANDARD_LOCAL_SQLITE", "ARCHIVE_ONLY"] = "STANDARD_LOCAL_SQLITE",
) -> tuple[ProjectScopeProfile, tuple[str, ...]]:
    """Enforce fail-closed subset checks over project scope and enabled attack templates."""
    allowed_cat_set = {c.upper() for c in target_allowed_categories}
    if requested_categories is None:
        resolved_categories = tuple(c for c in target_allowed_categories)
    else:
        resolved_categories_list: list[str] = []
        for cat in requested_categories:
            norm = cat.strip().upper()
            if norm not in allowed_cat_set:
                raise ProjectScopeError(
                    f"Operation category {cat!r} is outside target's permitted categories {sorted(allowed_cat_set)}."
                )
            if norm not in resolved_categories_list:
                resolved_categories_list.append(norm)
        resolved_categories = tuple(resolved_categories_list)

    if mutating_tests_allowed and not any(c in _MUTATING_CATEGORIES for c in resolved_categories):
        raise ProjectScopeError(
            "mutating_tests_allowed=True requires at least one mutating operation category permitted on the target."
        )

    supported_set = set(supported_templates_for_target)
    if requested_templates is None:
        enabled_templates = tuple(supported_templates_for_target)
    else:
        enabled_list: list[str] = []
        for tpl in requested_templates:
            clean_tpl = tpl.strip().upper()
            if clean_tpl not in supported_set:
                raise ProjectScopeError(
                    f"Template {tpl!r} is NOT supported/compatible with this target "
                    f"(supported: {sorted(supported_set)})."
                )
            if clean_tpl not in enabled_list:
                enabled_list.append(clean_tpl)
        enabled_templates = tuple(enabled_list)

    scope = ProjectScopeProfile(
        approved_workspace_root=target_approved_workspace,
        permitted_operation_categories=resolved_categories,
        supported_test_templates=tuple(supported_templates_for_target),
        mutating_tests_allowed=mutating_tests_allowed,
        evidence_retention=evidence_retention,
    )
    return scope, enabled_templates
