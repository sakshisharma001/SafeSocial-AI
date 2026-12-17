import pytest
from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def disable_live_threat_intel(monkeypatch):
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "false")


def test_health_endpoint():
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "UP"
    assert data["service"] == "safesocial-ai-service"


def test_benign_https_url_is_low_risk():
    resp = client.post("/analyze/url", json={"url": "https://github.com/sakshisharma001/SafeSocial-AI"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "LOW"
    assert data["defanged_url"].startswith("hxxps://github[.]com")
    assert "static" in data["ssrf_safe_note"].lower()


def test_ssrf_metadata_ip_is_flagged_high_without_fetching():
    resp = client.post("/analyze/url", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "HIGH"
    indicators = {f["indicator"] for f in data["findings"]}
    assert "INTERNAL_OR_SSRF_TARGET" in indicators


def test_unsafe_javascript_scheme_is_high_risk():
    resp = client.post("/analyze/url", json={"url": "javascript:alert(document.cookie)"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["risk_level"] == "HIGH"
    indicators = {f["indicator"] for f in data["findings"]}
    assert "UNSAFE_SCHEME" in indicators


def test_punycode_and_unicode_homograph_detected():
    resp_puny = client.post("/analyze/url", json={"url": "https://xn--pple-43d.com/signin"})
    assert resp_puny.status_code == 200
    assert resp_puny.json()["risk_level"] == "HIGH"

    # Cyrillic 'а' in pаypal.com
    resp_uni = client.post("/analyze/url", json={"url": "https://p\u0430ypal.com/login"})
    assert resp_uni.status_code == 200
    indicators = {f["indicator"] for f in resp_uni.json()["findings"]}
    assert "UNICODE_HOMOGRAPH_RISK" in indicators


def test_typosquatting_and_userinfo_obfuscation():
    resp_typo = client.post("/analyze/url", json={"url": "https://paypa1-verify.xyz/login"})
    assert resp_typo.status_code == 200
    data = resp_typo.json()
    assert data["risk_level"] == "HIGH"
    indicators = {f["indicator"] for f in data["findings"]}
    assert "TYPOSQUATTING_LOOKALIKE" in indicators
    assert "SUSPICIOUS_TLD" in indicators

    resp_at = client.post("/analyze/url", json={"url": "https://google.com@evil-phish.top/auth"})
    assert resp_at.status_code == 200
    at_indicators = {f["indicator"] for f in resp_at.json()["findings"]}
    assert "USERINFO_OBFUSCATION" in at_indicators


def test_blank_url_rejected():
    resp = client.post("/analyze/url", json={"url": "   "})
    assert resp.status_code == 422
