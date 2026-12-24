package com.safesocial.backend.api.dto;

import com.safesocial.backend.domain.FeedbackLabel;
import com.safesocial.backend.domain.ReviewStatus;
import java.time.Instant;
import java.util.UUID;

public record FeedbackResponse(
        UUID id,
        UUID analysisId,
        FeedbackLabel label,
        String notes,
        ReviewStatus reviewStatus,
        Instant createdAt
) {}
