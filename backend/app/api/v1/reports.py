"""Investigation report listing, generation, and download endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import desc, select
from sqlalchemy.orm import Session, joinedload

from app.database.engine import get_db
from app.database.models import Investigation, ReportRecord
from app.database.repository import record_audit_event
from app.reporting.generator import (
    build_report_filename,
    generate_csv_report,
    generate_pdf_report,
)
from app.services.investigation_service import serialize_investigation_detail

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


class GenerateReportRequest(BaseModel):
    investigation_id: int
    report_format: str = Field(pattern="^(pdf|csv)$")


@router.get("")
def list_reports(db: Session = Depends(get_db)):
    rows = (
        db.scalars(
            select(ReportRecord)
            .options(joinedload(ReportRecord.investigation))
            .order_by(desc(ReportRecord.generated_at))
        )
        .unique()
        .all()
    )
    return {
        "reports": [
            {
                "id": r.id,
                "investigation_id": r.investigation_id,
                "case_ref": r.investigation.case_ref if r.investigation else str(r.investigation_id),
                "target_summary": r.investigation.target_summary if r.investigation else "",
                "report_format": r.report_format,
                "file_name": r.file_name,
                "model_version_tag": r.model_version_tag,
                "generated_at": r.generated_at,
            }
            for r in rows
        ]
    }


@router.post("/generate")
def generate_report_endpoint(payload: GenerateReportRequest, db: Session = Depends(get_db)):
    detail = serialize_investigation_detail(db, payload.investigation_id)
    if not detail:
        raise HTTPException(status_code=404, detail=f"Investigation {payload.investigation_id} not found.")

    out_path = build_report_filename(detail["case_ref"], payload.report_format)
    if payload.report_format == "pdf":
        generate_pdf_report(detail, out_path)
    else:
        generate_csv_report(detail, out_path)

    rec = ReportRecord(
        investigation_id=detail["id"],
        report_format=payload.report_format,
        file_name=out_path.name,
        file_path=str(out_path),
        model_version_tag=detail["model_version_tag"],
    )
    db.add(rec)
    record_audit_event(
        db,
        event_type="report_generated",
        resource_type="report",
        resource_id=detail["case_ref"],
        summary=f"Generated {payload.report_format.upper()} report for {detail['case_ref']}",
    )
    db.commit()
    db.refresh(rec)

    inv = db.get(Investigation, detail["id"])
    return {
        "id": rec.id,
        "investigation_id": rec.investigation_id,
        "case_ref": inv.case_ref if inv else detail["case_ref"],
        "target_summary": inv.target_summary if inv else detail["target_summary"],
        "report_format": rec.report_format,
        "file_name": rec.file_name,
        "model_version_tag": rec.model_version_tag,
        "generated_at": rec.generated_at,
    }


@router.get("/{report_id}/download")
def download_report(report_id: int, db: Session = Depends(get_db)):
    rec = db.get(ReportRecord, report_id)
    if not rec:
        raise HTTPException(status_code=404, detail="Report not found.")
    file_path = Path(rec.file_path)
    if not file_path.exists():
        raise HTTPException(status_code=404, detail="Report file no longer exists on disk.")
    media_type = "application/pdf" if rec.report_format == "pdf" else "text/csv"
    return FileResponse(path=str(file_path), filename=rec.file_name, media_type=media_type)
