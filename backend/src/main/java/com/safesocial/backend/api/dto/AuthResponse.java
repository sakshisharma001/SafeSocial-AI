package com.safesocial.backend.api.dto;

import java.util.UUID;

public record AuthResponse(
        String accessToken,
        String tokenType,
        long expiresInMs,
        UUID userId,
        String email,
        String role
) {}
