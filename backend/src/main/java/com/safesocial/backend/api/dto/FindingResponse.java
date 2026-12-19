package com.safesocial.backend.api.dto;

import com.safesocial.backend.domain.FindingSource;
import com.safesocial.backend.domain.Severity;

public record FindingResponse(
        FindingSource source,
        String indicator,
        Severity severity,
        String explanation
) {}
