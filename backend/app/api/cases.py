from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Path, Query, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse
from starlette.datastructures import UploadFile

from backend.app.api.serializers import case_summary, result_view
from backend.app.deps import (
    LIMIT_ANALYSIS,
    LIMIT_EXPORT,
    LIMIT_SENSITIVE,
    PURGE_EXPIRED,
    CaseQueries,
    Cases,
    request_meta,
    require_permission,
)
from backend.app.errors import AppError, ErrorCode
from backend.app.security.rbac import Permission
from backend.app.services.auth import AuthContext

router = APIRouter(prefix="/cases", tags=["cases"])

Uploader = Annotated[AuthContext, Depends(require_permission(Permission.CASE_UPLOAD))]
Reader = Annotated[AuthContext, Depends(require_permission(Permission.CASE_READ_OWN, Permission.CASE_READ_ALL))]
Rerunner = Annotated[AuthContext, Depends(require_permission(Permission.CASE_RERUN))]
Deleter = Annotated[AuthContext, Depends(require_permission(Permission.CASE_DELETE))]
Exporter = Annotated[AuthContext, Depends(require_permission(Permission.CASE_EXPORT))]

CaseId = Annotated[str, Path(max_length=64)]
StatusFilter = Literal["queued", "processing", "completed", "encrypted", "rejected", "failed"]
SeverityFilter = Literal["low", "medium", "high"]

UPLOAD_SCHEMA = {
    "requestBody": {
        "required": True,
        "content": {
            "multipart/form-data": {
                "schema": {
                    "type": "object",
                    "required": ["file"],
                    "properties": {"file": {"type": "string", "format": "binary"}},
                }
            }
        },
    }
}


def analysis_response(outcome) -> dict:
    return {
        "duplicate": outcome.duplicate,
        "case": case_summary(outcome.case),
        "result": result_view(outcome.result),
    }


@router.post("", status_code=201, dependencies=[LIMIT_ANALYSIS, PURGE_EXPIRED], openapi_extra=UPLOAD_SCHEMA)
async def upload_case(request: Request, response: Response, context: Uploader, service: Cases):
    # parsed here rather than as a parameter, so the body is only read after every access check has passed
    async with request.form(max_files=1, max_fields=1) as form:
        file = form.get("file")
        if not isinstance(file, UploadFile):
            raise AppError(ErrorCode.VALIDATION_ERROR, details=[{"field": "file", "issue": "missing"}])
        outcome = await run_in_threadpool(
            service.submit_upload,
            user=context.user,
            stream=file.file,
            filename=file.filename,
            **request_meta(request),
        )
    if outcome.duplicate:
        response.status_code = 200
    return analysis_response(outcome)


@router.get("")
def list_cases(
    context: Reader,
    queries: CaseQueries,
    status: StatusFilter | None = None,
    severity: SeverityFilter | None = None,
    q: Annotated[str | None, Query(max_length=100)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    items, total = queries.list_cases(
        context.user, status=status, severity=severity, search=q, limit=limit, offset=offset
    )
    return {"items": [case_summary(item) for item in items], "total": total, "limit": limit, "offset": offset}


@router.get("/summary")
def case_counts(context: Reader, queries: CaseQueries):
    return queries.summary(context.user)


@router.get("/{case_id}")
def get_case(request: Request, case_id: CaseId, context: Reader, queries: CaseQueries, history_offset: int = Query(0, ge=0, le=2147483647)):
    detail = queries.detail(context.user, case_id, history_offset=history_offset, **request_meta(request))
    return {
        "case": case_summary(detail["case"]),
        "result": result_view(detail["result"]),
        "history": detail["history"],
        "history_total": detail["history_total"],
        "available_actions": detail["available_actions"],
    }


@router.post("/{case_id}/rerun", dependencies=[LIMIT_ANALYSIS])
def rerun_case(request: Request, case_id: CaseId, context: Rerunner, service: Cases):
    outcome = service.rerun(user=context.user, case_id=case_id, **request_meta(request))
    return analysis_response(outcome)


@router.delete("/{case_id}", dependencies=[LIMIT_SENSITIVE])
def delete_case(request: Request, case_id: CaseId, context: Deleter, service: Cases, confirm: bool = False):
    service.delete(user=context.user, case_id=case_id, confirmed=confirm, **request_meta(request))
    return {"status": "deleted"}


@router.get("/{case_id}/export", dependencies=[LIMIT_EXPORT])
def export_case(request: Request, case_id: CaseId, context: Exporter, queries: CaseQueries):
    report = queries.export_report(context.user, case_id, **request_meta(request))
    headers = {"Content-Disposition": f'attachment; filename="pdfguard-case-{case_id}.json"'}
    return JSONResponse(report, headers=headers)
