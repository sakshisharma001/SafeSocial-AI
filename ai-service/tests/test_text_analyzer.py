from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_fake_recruitment_scam_returns_scam_with_explanations():
    payload = {
        "text": (
            "Congratulations! You are selected for a remote internship. "
            "Pay Rs 1499 registration fee via UPI at https://job-verify.xyz/pay within 2 hours."
        )
    }
    resp = client.post("/analyze/text", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["predicted_label"] == "SCAM"
    assert data["scam_probability"] >= 0.65
    assert data["model_version"] == "baseline-v1"
    assert len(data["top_signals"]) > 0
    assert "UPFRONT_PAYMENT_REQUEST" in {r["indicator"] for r in data["rule_signals"]}
    assert "https://job-verify.xyz/pay" in data["extracted_urls"]


def test_legitimate_interview_message_is_safe():
    payload = {
        "text": (
            "Hi Sakshi, your technical interview for the Software Engineer Intern role "
            "is scheduled for Thursday at 3 PM via Google Meet."
        )
    }
    resp = client.post("/analyze/text", json=payload)
    assert resp.status_code == 200
    data = resp.json()
    assert data["predicted_label"] == "SAFE"
    assert data["scam_probability"] < 0.45
    assert data["rule_signals"] == []


def test_very_short_text_triggers_uncertainty_flag():
    resp = client.post("/analyze/text", json={"text": "hello check"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["uncertainty_flag"] is True
    assert data["predicted_label"] == "UNCERTAIN"


def test_blank_text_is_rejected():
    resp = client.post("/analyze/text", json={"text": "    "})
    assert resp.status_code == 422
