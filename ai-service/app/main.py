from fastapi import FastAPI

from app.schemas import (
    HealthResponse,
    TextAnalyzeRequest,
    TextAnalyzeResponse,
    UrlAnalyzeRequest,
    UrlAnalyzeResponse,
)
from app.services.text_analyzer import text_classifier_service
from app.services.url_analyzer import analyze_url

app = FastAPI(
    title="SafeSocial AI Service",
    version="0.1.0",
    description="SSRF-safe URL intelligence and ML text classification service."
)


@app.get("/health", response_model=HealthResponse)
def health() -> HealthResponse:
    return HealthResponse(status="UP", service="safesocial-ai-service", version="0.1.0")


@app.post("/analyze/url", response_model=UrlAnalyzeResponse)
def analyze_url_endpoint(payload: UrlAnalyzeRequest) -> UrlAnalyzeResponse:
    return analyze_url(payload.url)


@app.post("/analyze/text", response_model=TextAnalyzeResponse)
def analyze_text_endpoint(payload: TextAnalyzeRequest) -> TextAnalyzeResponse:
    return text_classifier_service.analyze_text(payload.text)
