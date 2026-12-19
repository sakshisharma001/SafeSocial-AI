package com.safesocial.backend.api.dto;

import com.safesocial.backend.domain.InputType;
import com.safesocial.backend.domain.RiskLevel;
import java.time.Instant;
import java.util.UUID;

public record AnalysisSummaryResponse(
        UUID id,
        InputType inputType,
        String contentPreview,
        RiskLevel riskLevel,
        double riskScore,
        boolean uncertaintyFlag,
        Instant createdAt
) {}
