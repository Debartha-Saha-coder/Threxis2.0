"""AI-assisted suspicious-message intake API."""

import logging
from typing import Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from app.api.deps import get_optional_user
from app.api.limiter import limiter
from app.database.connection import get_db
from app.models.scan import ScanResult
from app.models.user import User
from app.schemas.ai import IntakeAnalysisResponse
from app.services import gemini_service
from app.services.gemini_service import GeminiConfigurationError, GeminiServiceError
from app.services.scan_service import (
    create_scan_record,
    execute_scan,
    get_or_create_domain,
    get_or_create_url,
)
from app.services.url_validator import validate_and_normalize

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ai", tags=["AI Intake"])

MAX_TEXT_LENGTH = 20_000
MAX_SCREENSHOT_BYTES = 10 * 1024 * 1024
ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/png", "image/webp"}


@router.post("/analyze-intake", response_model=IntakeAnalysisResponse)
@limiter.limit("10/minute")
async def analyze_intake(
    request: Request,
    text: Optional[str] = Form(default=None),
    screenshot: Optional[UploadFile] = File(default=None),
    db: Session = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_user),
):
    """Analyze suspicious text and/or a screenshot, then return a grounded action plan."""
    message = text.strip() if text else ""
    if len(message) > MAX_TEXT_LENGTH:
        raise HTTPException(status_code=413, detail="Text input exceeds the 20,000 character limit.")
    if not message and screenshot is None:
        raise HTTPException(status_code=400, detail="Provide message text, a screenshot, or both.")

    screenshot_bytes = None
    screenshot_mime_type = None
    if screenshot is not None:
        screenshot_mime_type = (screenshot.content_type or "").split(";", 1)[0].lower()
        if screenshot_mime_type not in ALLOWED_IMAGE_TYPES:
            raise HTTPException(status_code=415, detail="Screenshot must be a JPEG, PNG, or WebP image.")
        screenshot_bytes = await screenshot.read(MAX_SCREENSHOT_BYTES + 1)
        if len(screenshot_bytes) > MAX_SCREENSHOT_BYTES:
            raise HTTPException(status_code=413, detail="Screenshot exceeds the 10 MB size limit.")
        if not screenshot_bytes:
            raise HTTPException(status_code=400, detail="Screenshot is empty.")

    try:
        extraction = await gemini_service.analyze_messy_input(
            message or None,
            screenshot_bytes,
            screenshot_mime_type,
        )
    except GeminiConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except GeminiServiceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    scan_results = None
    if extraction.extracted_urls:
        submitted_url = extraction.extracted_urls[0]
        validated = validate_and_normalize(submitted_url)
        if not validated.is_valid:
            scan_results = {
                "status": "not_scanned",
                "url": submitted_url,
                "error": validated.error,
            }
        else:
            domain = get_or_create_domain(validated.hostname, db)
            url_record = get_or_create_url(validated.normalized_url, domain, validated, db)
            scan = create_scan_record(
                url_record,
                current_user.id if current_user else None,
                db,
            )
            db.commit()
            await execute_scan(scan.id, db)
            scan_results = _combined_scan_results(scan.id, db)

    try:
        action_plan = await gemini_service.generate_action_plan(extraction, scan_results)
    except GeminiConfigurationError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except GeminiServiceError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    return IntakeAnalysisResponse(
        extraction=extraction,
        scan_results=scan_results,
        action_plan=action_plan,
    )


def _combined_scan_results(scan_id: int, db: Session) -> dict:
    from app.models.scan import Scan

    scan = db.get(Scan, scan_id)
    if scan is None:
        logger.error("Scan %d disappeared while assembling AI intake results", scan_id)
        raise HTTPException(status_code=500, detail="Unable to retrieve URL scan results.")

    results = {
        result.engine_name: {
            "score": result.score,
            "ran_successfully": result.ran_successfully,
            "error_message": result.error_message,
            "details": result.raw_result,
        }
        for result in db.query(ScanResult).filter(ScanResult.scan_id == scan_id).all()
    }
    return {
        "status": scan.status.value,
        "url": scan.url.normalized_url,
        "overall_risk_score": scan.overall_risk_score,
        "risk_classification": (
            scan.risk_classification.value if scan.risk_classification else None
        ),
        "engines": results,
    }
