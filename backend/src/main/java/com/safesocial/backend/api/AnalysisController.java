package com.safesocial.backend.api;

import com.safesocial.backend.api.dto.AnalysisDetailResponse;
import com.safesocial.backend.api.dto.AnalysisSummaryResponse;
import com.safesocial.backend.api.dto.CreateAnalysisRequest;
import com.safesocial.backend.api.dto.CreateFeedbackRequest;
import com.safesocial.backend.api.dto.FeedbackResponse;
import com.safesocial.backend.service.AnalysisService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/analyses")
public class AnalysisController {

    private final AnalysisService analysisService;

    public AnalysisController(AnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping
    public ResponseEntity<AnalysisDetailResponse> create(
            @Valid @RequestBody CreateAnalysisRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest) {
        AnalysisDetailResponse response = analysisService.analyze(
                request,
                authentication.getName(),
                extractClientIp(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping
    public ResponseEntity<List<AnalysisSummaryResponse>> history(Authentication authentication) {
        return ResponseEntity.ok(analysisService.getMyHistory(authentication.getName()));
    }

    @GetMapping("/{id}")
    public ResponseEntity<AnalysisDetailResponse> getById(
            @PathVariable UUID id,
            Authentication authentication) {
        return ResponseEntity.ok(analysisService.getById(id, authentication.getName()));
    }

    @PostMapping("/{id}/feedback")
    public ResponseEntity<FeedbackResponse> submitFeedback(
            @PathVariable UUID id,
            @Valid @RequestBody CreateFeedbackRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest) {
        FeedbackResponse response = analysisService.submitFeedback(
                id,
                request,
                authentication.getName(),
                extractClientIp(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @GetMapping("/{id}/feedback")
    public ResponseEntity<List<FeedbackResponse>> getFeedback(
            @PathVariable UUID id,
            Authentication authentication) {
        return ResponseEntity.ok(analysisService.getFeedbackForAnalysis(id, authentication.getName()));
    }

    private String extractClientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.isBlank()) {
            return forwarded.split(",")[0].trim();
        }
        return request.getRemoteAddr();
    }
}
