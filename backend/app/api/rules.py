from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from backend.app.api.serializers import rule_view
from backend.app.deps import LIMIT_SENSITIVE, Rules, request_meta, require_permission
from backend.app.security.rbac import Permission
from backend.app.services.auth import AuthContext
from backend.app.services.rules import EDITABLE_RULES, THRESHOLD_NAMES

router = APIRouter(prefix="/rules", tags=["rules"])

RuleReader = Annotated[AuthContext, Depends(require_permission(Permission.RULES_READ, Permission.RULES_WRITE))]
RuleWriter = Annotated[AuthContext, Depends(require_permission(Permission.RULES_WRITE))]


class RuleChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=200)
    base_version: int | None = Field(default=None, ge=1)
    weights: dict[str, StrictInt] | None = None
    thresholds: dict[str, StrictInt] | None = None


@router.get("")
def current_rules(context: RuleReader, service: Rules):
    rule = service.current()
    return {
        **rule_view(rule, service.author_names([rule])),
        "editable_rules": list(EDITABLE_RULES),
        "editable_thresholds": list(THRESHOLD_NAMES),
    }


@router.get("/versions")
def rule_versions(context: RuleReader, service: Rules):
    versions = service.versions()
    authors = service.author_names(versions)
    return {"items": [rule_view(version, authors) for version in versions]}


@router.put("", dependencies=[LIMIT_SENSITIVE])
def change_rules(request: Request, body: RuleChange, context: RuleWriter, service: Rules, confirm: bool = False):
    created = service.change_rules(
        actor=context.user,
        weights=body.weights,
        thresholds=body.thresholds,
        reason=body.reason,
        base_version=body.base_version,
        confirmed=confirm,
        **request_meta(request),
    )
    return rule_view(created, {context.user["id"]: context.user["username"]})
