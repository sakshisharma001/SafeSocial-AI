package com.safesocial.backend.api.dto;

import com.safesocial.backend.domain.FeedbackLabel;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

public record CreateFeedbackRequest(
        @NotNull(message = "Feedback label is required")
        FeedbackLabel label,

        @Size(max = 1000, message = "Notes must not exceed 1000 characters")
        String notes
) {}
