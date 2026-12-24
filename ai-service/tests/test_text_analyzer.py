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


def test_recruitment_fraud_rule_signals_detected():
    payload = {
        "text": (
            "Work from home guaranteed! Direct selection, no interview required. "
            "Earn Rs 5000 per day. Message us on Telegram to join our task group."
        )
    }
    resp = client.post("/analyze/text", json=payload)
    assert resp.status_code == 200
    indicators = {r["indicator"] for r in resp.json()["rule_signals"]}
    assert "FAKE_JOB_OFFER_NO_INTERVIEW" in indicators
    assert "OFF_PLATFORM_RECRUITER_LURE" in indicators


def test_spam_and_abusive_rule_signals_detected():
    spam_resp = client.post(
        "/analyze/text",
        json={"text": "Congratulations winner! Limited time offer, click here to claim your prize now."},
    )
    assert spam_resp.status_code == 200
    assert "SPAM_PROMO_PATTERN" in {r["indicator"] for r in spam_resp.json()["rule_signals"]}

    abuse_resp = client.post(
        "/analyze/text",
        json={"text": "Send money or I will leak your photos and expose you to everyone."},
    )
    assert abuse_resp.status_code == 200
    assert "ABUSIVE_OR_THREAT_LANGUAGE" in {r["indicator"] for r in abuse_resp.json()["rule_signals"]}
