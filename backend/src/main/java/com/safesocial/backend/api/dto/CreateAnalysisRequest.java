package com.safesocial.backend.api.dto;

import jakarta.validation.constraints.Size;

public record CreateAnalysisRequest(
        @Size(max = 5000, message = "Text must not exceed 5000 characters")
        String text,

        @Size(max = 2048, message = "URL must not exceed 2048 characters")
        String url
) {}
