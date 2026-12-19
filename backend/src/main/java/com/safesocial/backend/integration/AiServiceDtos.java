package com.safesocial.backend.integration;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.List;

public final class AiServiceDtos {

    private AiServiceDtos() {}

    public record TextAnalyzeRequest(String text) {}

    public record TokenSignal(
            String token,
            double weight,
            String direction
    ) {}

    public record TextRuleSignal(
            String indicator,
            String severity,
            String explanation
    ) {}

    public record TextAnalyzeResponse(
            @JsonProperty("predicted_label") String predictedLabel,
            @JsonProperty("scam_probability") double scamProbability,
            double confidence,
            @JsonProperty("uncertainty_flag") boolean uncertaintyFlag,
            @JsonProperty("model_version") String modelVersion,
            @JsonProperty("top_signals") List<TokenSignal> topSignals,
            @JsonProperty("rule_signals") List<TextRuleSignal> ruleSignals,
            @JsonProperty("extracted_urls") List<String> extractedUrls
    ) {}

    public record UrlAnalyzeRequest(String url) {}

    public record UrlFinding(
            String indicator,
            String severity,
            String explanation
    ) {}

    public record ThreatIntelResult(
            String provider,
            String verdict,
            @JsonProperty("malicious_count") int maliciousCount,
            boolean cached,
            String details
    ) {}

    public record UrlAnalyzeResponse(
            @JsonProperty("defanged_url") String defangedUrl,
            String scheme,
            String hostname,
            @JsonProperty("registered_domain") String registeredDomain,
            @JsonProperty("risk_score") double riskScore,
            @JsonProperty("risk_level") String riskLevel,
            List<UrlFinding> findings,
            @JsonProperty("threat_intel") ThreatIntelResult threatIntel,
            @JsonProperty("ssrf_safe_note") String ssrfSafeNote
    ) {}
}
