package com.safesocial.backend.service;

import com.safesocial.backend.api.dto.AnalysisDetailResponse;
import com.safesocial.backend.api.dto.AnalysisSummaryResponse;
import com.safesocial.backend.api.dto.CreateAnalysisRequest;
import com.safesocial.backend.api.dto.CreateFeedbackRequest;
import com.safesocial.backend.api.dto.FeedbackResponse;
import com.safesocial.backend.api.dto.FindingResponse;
import com.safesocial.backend.domain.Analysis;
import com.safesocial.backend.domain.AnalysisFinding;
import com.safesocial.backend.domain.Feedback;
import com.safesocial.backend.domain.InputType;
import com.safesocial.backend.domain.User;
import com.safesocial.backend.exception.ResourceNotFoundException;
import com.safesocial.backend.integration.AiServiceClient;
import com.safesocial.backend.integration.AiServiceDtos.TextAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.UrlAnalyzeResponse;
import com.safesocial.backend.repository.AnalysisFindingRepository;
import com.safesocial.backend.repository.AnalysisRepository;
import com.safesocial.backend.repository.FeedbackRepository;
import com.safesocial.backend.repository.UserRepository;
import com.safesocial.backend.service.ExplainableRiskEngine.FindingItem;
import com.safesocial.backend.service.ExplainableRiskEngine.RiskEvaluation;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AnalysisService {

    private final UserRepository userRepository;
    private final AnalysisRepository analysisRepository;
    private final AnalysisFindingRepository findingRepository;
    private final FeedbackRepository feedbackRepository;
    private final AiServiceClient aiServiceClient;
    private final ExplainableRiskEngine riskEngine;
    private final AuditLogService auditLogService;

    public AnalysisService(
            UserRepository userRepository,
            AnalysisRepository analysisRepository,
            AnalysisFindingRepository findingRepository,
            FeedbackRepository feedbackRepository,
            AiServiceClient aiServiceClient,
            ExplainableRiskEngine riskEngine,
            AuditLogService auditLogService) {
        this.userRepository = userRepository;
        this.analysisRepository = analysisRepository;
        this.findingRepository = findingRepository;
        this.feedbackRepository = feedbackRepository;
        this.aiServiceClient = aiServiceClient;
        this.riskEngine = riskEngine;
        this.auditLogService = auditLogService;
    }

    @Transactional
    public AnalysisDetailResponse analyze(CreateAnalysisRequest request, String userEmail, String ipAddress) {
        String text = normalizeBlank(request.text());
        String url = normalizeBlank(request.url());

        if (text == null && url == null) {
            throw new IllegalArgumentException("At least one of 'text' or 'url' must be provided");
        }

        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        InputType inputType = determineInputType(text, url);
        String combinedRaw = buildCombinedContent(text, url);
        String contentHash = sha256Hex(combinedRaw);
        String contentPreview = combinedRaw.length() > 500
                ? combinedRaw.substring(0, 497) + "..."
                : combinedRaw;

        boolean aiUnavailable = false;
        Optional<TextAnalyzeResponse> textResult = Optional.empty();
        Set<String> urlsToAnalyze = new LinkedHashSet<>();

        if (text != null) {
            textResult = aiServiceClient.analyzeText(text);
            if (textResult.isEmpty()) {
                aiUnavailable = true;
            } else if (textResult.get().extractedUrls() != null) {
                textResult.get().extractedUrls().stream().limit(3).forEach(urlsToAnalyze::add);
            }
        }

        if (url != null) {
            urlsToAnalyze.add(url);
        }

        List<UrlAnalyzeResponse> urlResults = new ArrayList<>();
        for (String targetUrl : urlsToAnalyze) {
            Optional<UrlAnalyzeResponse> res = aiServiceClient.analyzeUrl(targetUrl);
            if (res.isEmpty()) {
                aiUnavailable = true;
            } else {
                urlResults.add(res.get());
            }
        }

        RiskEvaluation evaluation = riskEngine.evaluate(textResult, urlResults, aiUnavailable);

        Analysis analysis = analysisRepository.save(new Analysis(
                user,
                inputType,
                contentHash,
                contentPreview,
                evaluation.riskLevel(),
                evaluation.riskScore(),
                evaluation.uncertaintyFlag(),
                evaluation.modelVersion()
        ));

        List<AnalysisFinding> savedFindings = new ArrayList<>();
        for (FindingItem item : evaluation.findings()) {
            savedFindings.add(findingRepository.save(new AnalysisFinding(
                    analysis,
                    item.source(),
                    item.indicator(),
                    item.severity(),
                    item.explanation()
            )));
        }

        auditLogService.record(
                user,
                "ANALYSIS_COMPLETED",
                ipAddress,
                "analysisId=" + analysis.getId() + ",risk=" + evaluation.riskLevel()
        );

        return toDetailResponse(analysis, savedFindings, evaluation.recommendedActions());
    }

    @Transactional(readOnly = true)
    public List<AnalysisSummaryResponse> getMyHistory(String userEmail) {
        User user = userRepository.findByEmail(userEmail)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        return analysisRepository.findByUserIdOrderByCreatedAtDesc(user.getId())
                .stream()
                .map(a -> new AnalysisSummaryResponse(
                        a.getId(),
                        a.getInputType(),
                        a.getContentPreview(),
                        a.getRiskLevel(),
                        a.getRiskScore(),
                        a.isUncertaintyFlag(),
                        a.getCreatedAt()
                ))
                .toList();
    }

    @Transactional(readOnly = true)
    public AnalysisDetailResponse getById(UUID analysisId, String userEmail) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResourceNotFoundException("Analysis not found"));

        // Strict ownership check to prevent IDOR (OWASP API1)
        if (!analysis.getUser().getEmail().equals(userEmail)) {
            throw new ResourceNotFoundException("Analysis not found");
        }

        List<AnalysisFinding> findings = findingRepository.findByAnalysisId(analysis.getId());
        List<String> recommendations = List.of(
                analysis.getRiskLevel().name().equals("HIGH")
                        ? "Treat this item as high risk; avoid clicking links, paying fees, or sharing credentials."
                        : "Verify sender identity through an official channel before taking action."
        );
        return toDetailResponse(analysis, findings, recommendations);
    }

    @Transactional
    public FeedbackResponse submitFeedback(
            UUID analysisId,
            CreateFeedbackRequest request,
            String userEmail,
            String ipAddress) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResourceNotFoundException("Analysis not found"));

        if (!analysis.getUser().getEmail().equals(userEmail)) {
            throw new ResourceNotFoundException("Analysis not found");
        }

        User user = analysis.getUser();
        String sanitizedNotes = normalizeBlank(request.notes());
        Feedback saved = feedbackRepository.save(new Feedback(
                analysis,
                user,
                request.label(),
                sanitizedNotes
        ));

        auditLogService.record(
                user,
                "FEEDBACK_SUBMITTED",
                ipAddress,
                "analysisId=" + analysis.getId() + ",label=" + request.label()
        );

        return toFeedbackResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<FeedbackResponse> getFeedbackForAnalysis(UUID analysisId, String userEmail) {
        Analysis analysis = analysisRepository.findById(analysisId)
                .orElseThrow(() -> new ResourceNotFoundException("Analysis not found"));

        if (!analysis.getUser().getEmail().equals(userEmail)) {
            throw new ResourceNotFoundException("Analysis not found");
        }

        return feedbackRepository.findByAnalysisIdOrderByCreatedAtDesc(analysisId)
                .stream()
                .map(this::toFeedbackResponse)
                .toList();
    }

    private FeedbackResponse toFeedbackResponse(Feedback feedback) {
        return new FeedbackResponse(
                feedback.getId(),
                feedback.getAnalysis().getId(),
                feedback.getLabel(),
                feedback.getNotes(),
                feedback.getReviewStatus(),
                feedback.getCreatedAt()
        );
    }

    private AnalysisDetailResponse toDetailResponse(
            Analysis analysis,
            List<AnalysisFinding> findings,
            List<String> recommendations) {
        List<FindingResponse> findingDtos = findings.stream()
                .map(f -> new FindingResponse(f.getSource(), f.getIndicator(), f.getSeverity(), f.getExplanation()))
                .toList();
        return new AnalysisDetailResponse(
                analysis.getId(),
                analysis.getInputType(),
                analysis.getContentPreview(),
                analysis.getRiskLevel(),
                analysis.getRiskScore(),
                analysis.isUncertaintyFlag(),
                analysis.getModelVersion(),
                findingDtos,
                recommendations,
                analysis.getCreatedAt()
        );
    }

    private InputType determineInputType(String text, String url) {
        if (text != null && url != null) {
            return InputType.COMBINED;
        }
        return text != null ? InputType.TEXT : InputType.URL;
    }

    private String buildCombinedContent(String text, String url) {
        if (text != null && url != null) {
            return text + " | URL: " + url;
        }
        return text != null ? text : url;
    }

    private String normalizeBlank(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }

    private String sha256Hex(String input) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256")
                    .digest(input.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", ex);
        }
    }
}
