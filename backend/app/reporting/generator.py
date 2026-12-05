"""PDF (ReportLab) and CSV investigation report generation."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.core.config import REPORTS_DIR


def _safe_para_text(text: Any) -> str:
    s = str(text or "")
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def generate_pdf_report(detail: Dict[str, Any], output_path: Path) -> Path:
    """Create a structured PDF forensic report for a persisted investigation."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=42,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "VTTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "VTH2",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#0e7490"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "VTBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=13,
    )

    story = [
        Paragraph("VEILTRACE — Investigation Report", title_style),
        Paragraph(
            f"<b>Case Reference:</b> {_safe_para_text(detail['case_ref'])} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Target Type:</b> {_safe_para_text(detail['target_type'].upper())} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Generated:</b> {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
            body_style,
        ),
        Spacer(1, 10),
    ]

    summary_rows = [
        ["Field", "Observed Value"],
        ["Target Summary", _safe_para_text(detail["target_summary"][:160])],
        ["Subject / Domain", _safe_para_text(detail["subject_or_domain"] or "N/A")],
        ["Model Version", _safe_para_text(detail["model_version_tag"])],
        [
            "ML Classification",
            f"{detail['ml_label']} (confidence: {detail['ml_confidence']:.3f})"
            if detail["ml_confidence"] is not None
            else detail["ml_label"],
        ],
        ["Heuristic Score", f"{detail['heuristic_score']:.1f} / 100"],
        ["External Reputation", f"{detail['external_reputation_status']}"],
        ["Final Risk Assessment", f"{detail['final_risk_score']:.1f} / 100 ({detail['risk_level']})"],
        ["Threat Category", _safe_para_text(detail["threat_category"])],
    ]
    tbl = Table(summary_rows, colWidths=[145, 380])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f8fafc")]),
            ]
        )
    )
    story.append(tbl)

    story.append(Paragraph("Explainable Assessment Summary", h2_style))
    story.append(Paragraph(_safe_para_text(detail["explanation"].get("plain_language_summary", "")), body_style))

    story.append(Paragraph("Observed Heuristic Evidence", h2_style))
    heur = detail.get("heuristic_indicators", [])
    if not heur:
        story.append(Paragraph("No deterministic heuristic rules triggered.", body_style))
    else:
        for h in heur:
            story.append(
                Paragraph(
                    f"&bull; <b>[{_safe_para_text(h['severity'])}] {_safe_para_text(h['title'])}</b> "
                    f"(+{h['score_contribution']}): {_safe_para_text(h['evidence'])}",
                    body_style,
                )
            )

    story.append(Paragraph("Extracted Indicators", h2_style))
    inds = detail.get("indicators", [])
    if not inds:
        story.append(Paragraph("No indicators extracted.", body_style))
    else:
        ind_rows = [["Type", "Normalized Value", "Provenance", "Risk Hint"]]
        for ind in inds[:25]:
            ind_rows.append(
                [
                    _safe_para_text(ind["indicator_type"]),
                    _safe_para_text(ind["normalized_value"][:75]),
                    _safe_para_text(ind["source_provenance"]),
                    _safe_para_text(ind["risk_hint"]),
                ]
            )
        itbl = Table(ind_rows, colWidths=[80, 230, 130, 85])
        itbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
                ]
            )
        )
        story.append(itbl)

    story.append(Paragraph("Limitations & Epistemic Caveats", h2_style))
    for lim in detail.get("limitations", []):
        story.append(Paragraph(f"&bull; {_safe_para_text(lim)}", body_style))

    doc.build(story)
    return output_path


def generate_csv_report(detail: Dict[str, Any], output_path: Path) -> Path:
    """Create a structured CSV report containing case summary, indicators, evidence, and limitations."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    buf = io.StringIO()
    writer = csv.writer(buf)

    writer.writerow(["section", "key", "value", "provenance_or_detail"])
    writer.writerow(["case_summary", "case_ref", detail["case_ref"], detail["target_type"]])
    writer.writerow(["case_summary", "created_at", str(detail["created_at"]), ""])
    writer.writerow(["case_summary", "model_version", detail["model_version_tag"], ""])
    writer.writerow(["case_summary", "ml_label", detail["ml_label"], str(detail["ml_confidence"])])
    writer.writerow(["case_summary", "heuristic_score", detail["heuristic_score"], ""])
    writer.writerow(["case_summary", "final_risk_score", detail["final_risk_score"], detail["risk_level"]])
    writer.writerow(["case_summary", "summary", detail["explanation"].get("plain_language_summary", ""), ""])

    for ind in detail.get("indicators", []):
        writer.writerow(["indicator", ind["indicator_type"], ind["normalized_value"], ind["source_provenance"]])

    for h in detail.get("heuristic_indicators", []):
        writer.writerow(["heuristic_evidence", h["rule_id"], h["title"], h["evidence"]])

    for lim in detail.get("limitations", []):
        writer.writerow(["limitation", "caveat", lim, ""])

    output_path.write_text(buf.getvalue(), encoding="utf-8")
    return output_path


def build_report_filename(case_ref: str, report_format: str) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    ext = "pdf" if report_format == "pdf" else "csv"
    safe_ref = "".join(c for c in case_ref if c.isalnum() or c in ("-", "_"))
    return REPORTS_DIR / f"{safe_ref}_{stamp}.{ext}"
