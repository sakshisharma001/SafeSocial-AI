package com.safesocial.backend.service;

import com.safesocial.backend.domain.FindingSource;
import com.safesocial.backend.domain.RiskLevel;
import com.safesocial.backend.domain.Severity;
import com.safesocial.backend.integration.AiServiceDtos.TextAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.TextRuleSignal;
import com.safesocial.backend.integration.AiServiceDtos.TokenSignal;
import com.safesocial.backend.integration.AiServiceDtos.UrlAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.UrlFinding;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.springframework.stereotype.Component;

@Component
public class ExplainableRiskEngine {

    public record FindingItem(
            FindingSource source,
            String indicator,
            Severity severity,
            String explanation
    ) {}

    public record RiskEvaluation(
            RiskLevel riskLevel,
            double riskScore,
            boolean uncertaintyFlag,
            String modelVersion,
            List<FindingItem> findings,
            List<String> recommendedActions
    ) {}

    public RiskEvaluation evaluate(
            Optional<TextAnalyzeResponse> textResult,
            List<UrlAnalyzeResponse> urlResults,
            boolean aiUnavailable) {

        List<FindingItem> findings = new ArrayList<>();
        double textScore = 0.0;
        double maxUrlScore = 0.0;
        boolean uncertainty = aiUnavailable;
        String modelVersion = "fallback-rules-only";

        if (textResult.isPresent()) {
            TextAnalyzeResponse tr = textResult.get();
            modelVersion = tr.modelVersion();
            textScore = tr.scamProbability();
            uncertainty = uncertainty || tr.uncertaintyFlag();

            if ("SCAM".equals(tr.predictedLabel())) {
                String tokens = tr.topSignals().stream()
                        .filter(s -> "SCAM".equals(s.direction()))
                        .limit(3)
                        .map(TokenSignal::token)
                        .collect(Collectors.joining(", "));
                String reason = tokens.isBlank()
                        ? String.format("Text classifier flagged scam patterns (%.0f%% confidence).", tr.confidence() * 100)
                        : String.format("Text classifier flagged scam language (%.0f%% confidence). Key terms: %s.",
                                tr.confidence() * 100, tokens);
                findings.add(new FindingItem(
                        FindingSource.ML,
                        "ML_SCAM_CLASSIFICATION",
                        tr.scamProbability() >= 0.75 ? Severity.HIGH : Severity.MEDIUM,
                        reason
                ));
            } else if (tr.uncertaintyFlag()) {
                findings.add(new FindingItem(
                        FindingSource.ML,
                        "ML_UNCERTAIN_CLASSIFICATION",
                        Severity.LOW,
                        "Text classifier could not reach high certainty; inspect context carefully."
                ));
            }

            for (TextRuleSignal rule : tr.ruleSignals()) {
                findings.add(new FindingItem(
                        FindingSource.RULE,
                        rule.indicator(),
                        parseSeverity(rule.severity()),
                        rule.explanation()
                ));
            }
        }

        for (UrlAnalyzeResponse ur : urlResults) {
            maxUrlScore = Math.max(maxUrlScore, ur.riskScore());
            for (UrlFinding uf : ur.findings()) {
                findings.add(new FindingItem(
                        FindingSource.URL_INTEL,
                        uf.indicator(),
                        parseSeverity(uf.severity()),
                        uf.explanation() + " (Target: " + ur.defangedUrl() + ")"
                ));
            }
        }

        if (aiUnavailable) {
            findings.add(new FindingItem(
                    FindingSource.RULE,
                    "AI_SERVICE_UNAVAILABLE",
                    Severity.LOW,
                    "Automated AI analysis service was temporarily unreachable; results are incomplete."
            ));
        }

        boolean hasHighFinding = findings.stream().anyMatch(f -> f.severity() == Severity.HIGH);
        boolean hasMediumFinding = findings.stream().anyMatch(f -> f.severity() == Severity.MEDIUM);

        double combinedScore = Math.max(textScore, maxUrlScore);
        if (hasHighFinding) {
            combinedScore = Math.max(combinedScore, 0.75);
        } else if (hasMediumFinding) {
            combinedScore = Math.max(combinedScore, 0.45);
        }
        combinedScore = Math.round(Math.min(1.0, Math.max(0.0, combinedScore)) * 1000.0) / 1000.0;

        RiskLevel riskLevel;
        if (combinedScore >= 0.65 || hasHighFinding) {
            riskLevel = RiskLevel.HIGH;
        } else if (combinedScore >= 0.30 || hasMediumFinding) {
            riskLevel = RiskLevel.MEDIUM;
        } else if (uncertainty) {
            riskLevel = RiskLevel.UNCERTAIN;
        } else {
            riskLevel = RiskLevel.LOW;
        }

        List<String> recommendations = buildRecommendations(riskLevel, findings, !urlResults.isEmpty());

        return new RiskEvaluation(
                riskLevel,
                combinedScore,
                uncertainty,
                modelVersion,
                findings,
                recommendations
        );
    }

    private List<String> buildRecommendations(
            RiskLevel riskLevel,
            List<FindingItem> findings,
            boolean hasUrls) {

        Set<String> actions = new LinkedHashSet<>();
        Set<String> indicators = findings.stream()
                .map(FindingItem::indicator)
                .collect(Collectors.toSet());

        if (indicators.contains("UPFRONT_PAYMENT_REQUEST")) {
            actions.add("Do not pay any registration fee, security deposit, or shipping charge; legitimate employers never charge candidates.");
        }
        if (indicators.contains("CREDENTIAL_OR_OTP_LURE")) {
            actions.add("Never share your OTP, UPI PIN, CVV, or account passwords with anyone.");
        }
        if (indicators.contains("REMOTE_ACCESS_APP_LURE")) {
            actions.add("Do not install remote-access apps (AnyDesk/TeamViewer) or unknown APK files requested by strangers.");
        }
        if (indicators.contains("FAKE_JOB_OFFER_NO_INTERVIEW") || indicators.contains("OFF_PLATFORM_RECRUITER_LURE")) {
            actions.add("Verify job or internship offers on the company's official careers page instead of Telegram or WhatsApp groups.");
        }
        if (indicators.contains("ABUSIVE_OR_THREAT_LANGUAGE")) {
            actions.add("Preserve screenshots as evidence, do not send money, block the sender, and report threats to the platform or cybercrime helpline.");
        }
        if (hasUrls && (riskLevel == RiskLevel.HIGH || riskLevel == RiskLevel.MEDIUM)) {
            actions.add("Do not click the suspicious link; visit the organization's official website or app directly.");
        }

        if (riskLevel == RiskLevel.HIGH) {
            actions.add("Block and report the sender on the platform, and warn others if this targets students or job seekers.");
        } else if (riskLevel == RiskLevel.MEDIUM || riskLevel == RiskLevel.UNCERTAIN) {
            actions.add("Verify the sender's identity through an independent official channel before replying or sharing information.");
        } else {
            actions.add("No strong scam indicators detected, but stay cautious before sharing personal or financial details.");
        }

        return List.copyOf(actions);
    }

    private Severity parseSeverity(String raw) {
        try {
            return Severity.valueOf(raw.toUpperCase());
        } catch (Exception ex) {
            return Severity.MEDIUM;
        }
    }
}
