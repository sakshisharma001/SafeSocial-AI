import json
import re
import threading
from pathlib import Path

import joblib
from sklearn.pipeline import Pipeline

from app.schemas import TextAnalyzeResponse, TextRuleSignal, TokenSignal
from ml.train_baseline import (
    DEFAULT_METRICS_PATH,
    DEFAULT_MODEL_PATH,
    normalize_text,
    train_and_evaluate,
)

URL_REGEX = re.compile(r"(?:https?|hxxps?)://[^\s<>\"']+", re.IGNORECASE)

RULE_PATTERNS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "UPFRONT_PAYMENT_REQUEST",
        "HIGH",
        re.compile(
            r"\b(?:registration fee|security deposit|processing fee|shipping charge|starter fee|agreement.*fee|pay rs|transfer rs|send \d+ usdt)\b",
            re.IGNORECASE,
        ),
        "Message requests an upfront fee, deposit, or transfer, a common hallmark of recruitment and prize scams.",
    ),
    (
        "CREDENTIAL_OR_OTP_LURE",
        "HIGH",
        re.compile(
            r"\b(?:share.*otp|enter.*upi pin|cvv|netbanking pin|backup codes|passbook photo|aadhaar.*otp)\b",
            re.IGNORECASE,
        ),
        "Message asks for sensitive credentials such as OTP, UPI PIN, CVV, or banking codes.",
    ),
    (
        "REMOTE_ACCESS_APP_LURE",
        "HIGH",
        re.compile(r"\b(?:anydesk|teamviewer|quicksupport|download.*apk)\b", re.IGNORECASE),
        "Message urges installing remote-access software or an APK file.",
    ),
    (
        "CRYPTO_GUARANTEED_RETURN",
        "HIGH",
        re.compile(
            r"\b(?:double your (?:bitcoin|money|eth)|guaranteed.*(?:profit|return)|2x back)\b",
            re.IGNORECASE,
        ),
        "Message promises guaranteed or doubled cryptocurrency returns.",
    ),
    (
        "URGENCY_PRESSURE",
        "MEDIUM",
        re.compile(
            r"\b(?:within \d+ hours?|blocked today|suspended|disconnected|act immediately|urgent|final warning|expires in \d+)\b",
            re.IGNORECASE,
        ),
        "Message uses artificial urgency or account-suspension threats to pressure quick action.",
    ),
    (
        "FAKE_JOB_OFFER_NO_INTERVIEW",
        "MEDIUM",
        re.compile(
            r"\b(?:no interview|without interview|direct selection|earn\s+(?:rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:per|a|\/)\s*(?:day|hour|week)|part[- ]time (?:task|job).*telegram|work from home.*guaranteed)\b",
            re.IGNORECASE,
        ),
        "Message promises guaranteed selection or unusually high pay without an interview, a common fake recruitment pattern.",
    ),
    (
        "OFF_PLATFORM_RECRUITER_LURE",
        "MEDIUM",
        re.compile(
            r"\b(?:contact (?:hr|us|recruiter)?\s*on\s*(?:telegram|whatsapp)|message\s+(?:me|us)\s+on\s+(?:telegram|whatsapp)|join\s+(?:our\s+)?telegram\s+(?:group|channel)\s+(?:for|to)\s+(?:job|task|earn|salary))\b",
            re.IGNORECASE,
        ),
        "Message moves a job or task conversation to Telegram or WhatsApp, away from verifiable corporate channels.",
    ),
    (
        "SPAM_PROMO_PATTERN",
        "LOW",
        re.compile(
            r"\b(?:limited time offer|click here to claim|free gift|you have won|congratulations winner|100% free|exclusive giveaway|claim your (?:prize|reward|bonus))\b",
            re.IGNORECASE,
        ),
        "Message contains promotional spam or prize-claim language commonly used in bulk unsolicited campaigns.",
    ),
    (
        "ABUSIVE_OR_THREAT_LANGUAGE",
        "HIGH",
        re.compile(
            r"\b(?:i will (?:leak|expose|ruin|destroy|hurt|kill) you|send money or (?:i will|we will)|leak your (?:photos|videos|nudes|data)|blackmail|you are a (?:loser|idiot|worthless|moron)|kill yourself)\b",
            re.IGNORECASE,
        ),
        "Message contains abusive, harassing, or extortion/blackmail threat language.",
    ),
]


class TextClassifierService:
    def __init__(
        self,
        model_path: Path = DEFAULT_MODEL_PATH,
        metrics_path: Path = DEFAULT_METRICS_PATH,
    ) -> None:
        self._model_path = model_path
        self._metrics_path = metrics_path
        self._pipeline: Pipeline | None = None
        self._model_version = "baseline-v1"
        self._lock = threading.Lock()

    def _ensure_loaded(self) -> Pipeline:
        if self._pipeline is not None:
            return self._pipeline
        with self._lock:
            if self._pipeline is not None:
                return self._pipeline
            if not self._model_path.exists():
                train_and_evaluate(model_path=self._model_path, metrics_path=self._metrics_path)
            self._pipeline = joblib.load(self._model_path)
            if self._metrics_path.exists():
                try:
                    metrics = json.loads(self._metrics_path.read_text(encoding="utf-8"))
                    self._model_version = metrics.get("model_version", "baseline-v1")
                except (OSError, ValueError):
                    pass
            return self._pipeline

    def _extract_top_signals(self, pipeline: Pipeline, clean_text: str, limit: int = 5) -> list[TokenSignal]:
        vectorizer = pipeline.named_steps["tfidf"]
        clf = pipeline.named_steps["clf"]
        vec = vectorizer.transform([clean_text])
        feature_names = vectorizer.get_feature_names_out()
        coefs = clf.coef_[0]

        contributions: list[tuple[str, float]] = []
        for idx, value in zip(vec.indices, vec.data):
            weight = float(value * coefs[idx])
            contributions.append((str(feature_names[idx]), weight))

        contributions.sort(key=lambda item: abs(item[1]), reverse=True)
        return [
            TokenSignal(
                token=token,
                weight=round(weight, 4),
                direction="SCAM" if weight >= 0 else "SAFE",
            )
            for token, weight in contributions[:limit]
        ]

    def _extract_rule_signals(self, clean_text: str) -> list[TextRuleSignal]:
        signals: list[TextRuleSignal] = []
        for indicator, severity, pattern, explanation in RULE_PATTERNS:
            if pattern.search(clean_text):
                signals.append(TextRuleSignal(
                    indicator=indicator,
                    severity=severity,  # type: ignore[arg-type]
                    explanation=explanation,
                ))
        return signals

    def analyze_text(self, raw_text: str) -> TextAnalyzeResponse:
        pipeline = self._ensure_loaded()
        clean_text = normalize_text(raw_text)

        scam_prob = float(pipeline.predict_proba([clean_text])[0][1])
        scam_prob = round(max(0.0, min(1.0, scam_prob)), 4)

        top_signals = self._extract_top_signals(pipeline, clean_text)
        rule_signals = self._extract_rule_signals(clean_text)
        extracted_urls = list(dict.fromkeys(URL_REGEX.findall(raw_text)))

        is_short = len(clean_text) < 15
        in_ambiguous_band = 0.38 <= scam_prob <= 0.62
        uncertainty_flag = is_short or in_ambiguous_band

        if uncertainty_flag and not any(r.severity == "HIGH" for r in rule_signals):
            predicted_label = "UNCERTAIN"
        elif scam_prob >= 0.5:
            predicted_label = "SCAM"
        else:
            predicted_label = "SAFE"

        confidence = round(max(scam_prob, 1.0 - scam_prob), 4)

        return TextAnalyzeResponse(
            predicted_label=predicted_label,
            scam_probability=scam_prob,
            confidence=confidence,
            uncertainty_flag=uncertainty_flag,
            model_version=self._model_version,
            top_signals=top_signals,
            rule_signals=rule_signals,
            extracted_urls=extracted_urls,
        )


text_classifier_service = TextClassifierService()
