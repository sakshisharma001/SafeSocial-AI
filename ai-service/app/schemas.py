from typing import Literal
from pydantic import BaseModel, Field, field_validator

from app.services.threat_intel import ThreatIntelResult


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str


class UrlAnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="Untrusted URL to inspect statically")

    @field_validator("url")
    @classmethod
    def strip_and_validate(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("URL must not be blank")
        return cleaned


class UrlFinding(BaseModel):
    indicator: str
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    explanation: str


class UrlAnalyzeResponse(BaseModel):
    defanged_url: str
    scheme: str
    hostname: str | None
    registered_domain: str | None
    risk_score: float = Field(..., ge=0.0, le=1.0)
    risk_level: Literal["LOW", "MEDIUM", "HIGH", "UNCERTAIN"]
    findings: list[UrlFinding]
    threat_intel: ThreatIntelResult | None = None
    ssrf_safe_note: str


class TextAnalyzeRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=5000, description="User-submitted text to classify")

    @field_validator("text")
    @classmethod
    def strip_and_validate_text(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("Text must not be blank")
        return cleaned


class TokenSignal(BaseModel):
    token: str
    weight: float
    direction: Literal["SCAM", "SAFE"]


class TextRuleSignal(BaseModel):
    indicator: str
    severity: Literal["LOW", "MEDIUM", "HIGH"]
    explanation: str


class TextAnalyzeResponse(BaseModel):
    predicted_label: Literal["SCAM", "SAFE", "UNCERTAIN"]
    scam_probability: float = Field(..., ge=0.0, le=1.0)
    confidence: float = Field(..., ge=0.0, le=1.0)
    uncertainty_flag: bool
    model_version: str
    top_signals: list[TokenSignal]
    rule_signals: list[TextRuleSignal]
    extracted_urls: list[str]

