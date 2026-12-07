"""Schemas for AI-assisted intake and action plans."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class MessyInputExtraction(BaseModel):
    extracted_urls: list[str] = Field(default_factory=list)
    impersonated_brand: str | None = None
    social_engineering_flags: list[str] = Field(default_factory=list)
    summary: str
    suspicion_level: Literal["low", "medium", "high", "critical", "unknown"]


class VerifiedActionPlan(BaseModel):
    verdict_headline: str
    plain_english_explanation: str
    immediate_actions: list[str]
    what_to_do_if_clicked: list[str]
    confidence_note: str


class IntakeAnalysisResponse(BaseModel):
    extraction: MessyInputExtraction
    scan_results: dict | None
    action_plan: VerifiedActionPlan
