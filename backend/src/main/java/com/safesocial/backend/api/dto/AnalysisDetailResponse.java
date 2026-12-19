package com.safesocial.backend.api.dto;

import com.safesocial.backend.domain.InputType;
import com.safesocial.backend.domain.RiskLevel;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record AnalysisDetailResponse(
        UUID id,
        InputType inputType,
        String contentPreview,
        RiskLevel riskLevel,
        double riskScore,
        boolean uncertaintyFlag,
        String modelVersion,
        List<FindingResponse> findings,
        List<String> recommendedActions,
        Instant createdAt
) {}
