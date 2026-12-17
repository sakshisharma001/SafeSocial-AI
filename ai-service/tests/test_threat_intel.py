import httpx
import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.services.threat_intel import threat_intel_client

client = TestClient(app)


@pytest.fixture(autouse=True)
def reset_cache_and_env(monkeypatch):
    threat_intel_client.clear_cache()
    monkeypatch.setenv("THREAT_INTEL_ENABLED", "true")
    monkeypatch.delenv("THREAT_INTEL_API_KEY", raising=False)
    yield
    threat_intel_client.clear_cache()


def test_urlhaus_malicious_match_boosts_risk_and_caches(monkeypatch):
    call_count = 0

    class MockResponse:
        status_code = 200

        def json(self):
            return {"query_status": "ok", "threat": "malware_download"}

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None):
            nonlocal call_count
            call_count += 1
            return MockResponse()

    monkeypatch.setattr(httpx, "Client", MockClient)

    resp1 = client.post("/analyze/url", json={"url": "https://evil-drop.example.org/payload"})
    assert resp1.status_code == 200
    d1 = resp1.json()
    assert d1["risk_level"] == "HIGH"
    assert d1["threat_intel"]["provider"] == "urlhaus"
    assert d1["threat_intel"]["verdict"] == "MALICIOUS"
    assert d1["threat_intel"]["cached"] is False
    assert "THREAT_INTEL_MATCH" in {f["indicator"] for f in d1["findings"]}

    # Second identical call must hit TTL cache
    resp2 = client.post("/analyze/url", json={"url": "https://evil-drop.example.org/payload"})
    assert resp2.status_code == 200
    d2 = resp2.json()
    assert d2["threat_intel"]["cached"] is True
    assert call_count == 1


def test_virustotal_used_when_api_key_present(monkeypatch):
    monkeypatch.setenv("THREAT_INTEL_API_KEY", "dummy-vt-key")

    class MockResponse:
        status_code = 200

        def json(self):
            return {
                "data": {
                    "attributes": {
                        "last_analysis_stats": {"malicious": 4, "suspicious": 1, "harmless": 60}
                    }
                }
            }

    class MockClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def get(self, url, headers=None):
            assert headers["x-apikey"] == "dummy-vt-key"
            return MockResponse()

    monkeypatch.setattr(httpx, "Client", MockClient)

    resp = client.post("/analyze/url", json={"url": "https://phish-test.example.com/login"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["threat_intel"]["provider"] == "virustotal"
    assert data["threat_intel"]["verdict"] == "MALICIOUS"
    assert data["threat_intel"]["malicious_count"] == 4


def test_timeout_falls_back_gracefully_without_crashing(monkeypatch):
    class FailingClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, url, data=None):
            raise httpx.ReadTimeout("Timed out")

    monkeypatch.setattr(httpx, "Client", FailingClient)

    resp = client.post("/analyze/url", json={"url": "https://example.com/safe-page"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["threat_intel"]["verdict"] == "UNAVAILABLE"
    assert data["risk_level"] == "LOW"


def test_ssrf_target_skips_external_threat_intel(monkeypatch):
    called = False

    class SpyClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *args, **kwargs):
            nonlocal called
            called = True
            raise AssertionError("Should not call external threat intel for internal/SSRF URL")

    monkeypatch.setattr(httpx, "Client", SpyClient)

    resp = client.post("/analyze/url", json={"url": "http://169.254.169.254/latest/meta-data/"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["threat_intel"]["verdict"] == "SKIPPED"
    assert called is False
