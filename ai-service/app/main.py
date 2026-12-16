from fastapi import FastAPI

from app.schemas import HealthResponse, UrlAnalyzeRequest, UrlAnalyzeResponse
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
