package com.safesocial.backend.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.safesocial.backend.domain.User;
import com.safesocial.backend.domain.UserRole;
import com.safesocial.backend.integration.AiServiceClient;
import com.safesocial.backend.integration.AiServiceDtos.TextAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.TextRuleSignal;
import com.safesocial.backend.integration.AiServiceDtos.TokenSignal;
import com.safesocial.backend.integration.AiServiceDtos.UrlAnalyzeResponse;
import com.safesocial.backend.integration.AiServiceDtos.UrlFinding;
import com.safesocial.backend.repository.AuditLogRepository;
import com.safesocial.backend.repository.UserRepository;
import com.safesocial.backend.security.JwtService;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AnalysisControllerTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AuditLogRepository auditLogRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JwtService jwtService;

    @MockitoBean
    private AiServiceClient aiServiceClient;

    private String userAToken;
    private String userBToken;

    @BeforeEach
    void setupUsers() {
        User userA = userRepository.findByEmail("alice@example.com")
                .orElseGet(() -> userRepository.save(new User(
                        "alice@example.com",
                        passwordEncoder.encode("Password123!"),
                        UserRole.USER
                )));
        User userB = userRepository.findByEmail("bob@example.com")
                .orElseGet(() -> userRepository.save(new User(
                        "bob@example.com",
                        passwordEncoder.encode("Password123!"),
                        UserRole.USER
                )));
        userAToken = jwtService.generateToken(userA);
        userBToken = jwtService.generateToken(userB);
    }

    @Test
    void combinedAnalysisCombinesMlRulesAndUrlIntelAndEnforcesIdor() throws Exception {
        when(aiServiceClient.analyzeText(anyString())).thenReturn(Optional.of(new TextAnalyzeResponse(
                "SCAM",
                0.89,
                0.89,
                false,
                "baseline-v1",
                List.of(new TokenSignal("registration fee", 1.42, "SCAM")),
                List.of(new TextRuleSignal(
                        "UPFRONT_PAYMENT_REQUEST",
                        "HIGH",
                        "Requests upfront registration fee."
                )),
                List.of("https://paypa1-job.xyz/fee")
        )));

        when(aiServiceClient.analyzeUrl("https://paypa1-job.xyz/fee")).thenReturn(Optional.of(new UrlAnalyzeResponse(
                "hxxps://paypa1-job[.]xyz/fee",
                "https",
                "paypa1-job.xyz",
                "paypa1-job.xyz",
                0.85,
                "HIGH",
                List.of(new UrlFinding(
                        "TYPOSQUATTING_LOOKALIKE",
                        "HIGH",
                        "Domain resembles paypal."
                )),
                null,
                "Static analysis"
        )));

        String payload = """
                {
                  "text": "Pay Rs 999 registration fee at https://paypa1-job.xyz/fee"
                }
                """;

        MvcResult result = mockMvc.perform(post("/api/analyses")
                        .header("Authorization", "Bearer " + userAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.riskLevel").value("HIGH"))
                .andExpect(jsonPath("$.modelVersion").value("baseline-v1"))
                .andExpect(jsonPath("$.findings.length()").value(3))
                .andExpect(jsonPath("$.recommendedActions").isNotEmpty())
                .andReturn();

        String body = result.getResponse().getContentAsString();
        String analysisId = body.replaceAll(".*\"id\":\"([^\"]+)\".*", "$1");

        // Owner can fetch detail & see in history
        mockMvc.perform(get("/api/analyses/" + analysisId)
                        .header("Authorization", "Bearer " + userAToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(analysisId));

        mockMvc.perform(get("/api/analyses")
                        .header("Authorization", "Bearer " + userAToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].id").value(analysisId));

        // Different user must NOT access Alice's analysis (IDOR prevention)
        mockMvc.perform(get("/api/analyses/" + analysisId)
                        .header("Authorization", "Bearer " + userBToken))
                .andExpect(status().isNotFound());

        assertThat(auditLogRepository.findAll())
                .extracting("eventType")
                .contains("ANALYSIS_COMPLETED");
    }

    @Test
    void aiServiceOutageFallsBackGracefullyToUncertain() throws Exception {
        when(aiServiceClient.analyzeText(anyString())).thenReturn(Optional.empty());

        mockMvc.perform(post("/api/analyses")
                        .header("Authorization", "Bearer " + userAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"text\": \"Please confirm your interview slot.\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.riskLevel").value("UNCERTAIN"))
                .andExpect(jsonPath("$.uncertaintyFlag").value(true))
                .andExpect(jsonPath("$.modelVersion").value("fallback-rules-only"));
    }

    @Test
    void emptyPayloadIsRejectedWith400() throws Exception {
        mockMvc.perform(post("/api/analyses")
                        .header("Authorization", "Bearer " + userAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"text\": \"   \", \"url\": \"\"}"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void feedbackSubmissionEnforcesOwnershipAndRecordsAuditLog() throws Exception {
        when(aiServiceClient.analyzeText(anyString())).thenReturn(Optional.of(new TextAnalyzeResponse(
                "SAFE",
                0.12,
                0.88,
                false,
                "baseline-v1",
                List.of(),
                List.of(),
                List.of()
        )));

        MvcResult result = mockMvc.perform(post("/api/analyses")
                        .header("Authorization", "Bearer " + userAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"text\": \"Hi, your interview is confirmed for Monday at 10 AM.\"}"))
                .andExpect(status().isCreated())
                .andReturn();

        String analysisId = result.getResponse().getContentAsString()
                .replaceAll(".*\"id\":\"([^\"]+)\".*", "$1");

        mockMvc.perform(post("/api/analyses/" + analysisId + "/feedback")
                        .header("Authorization", "Bearer " + userAToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"label\": \"HELPFUL\", \"notes\": \"Clear explanation\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.analysisId").value(analysisId))
                .andExpect(jsonPath("$.label").value("HELPFUL"));

        mockMvc.perform(get("/api/analyses/" + analysisId + "/feedback")
                        .header("Authorization", "Bearer " + userAToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].label").value("HELPFUL"));

        // Different user must NOT submit or read feedback on Alice's analysis
        mockMvc.perform(post("/api/analyses/" + analysisId + "/feedback")
                        .header("Authorization", "Bearer " + userBToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"label\": \"FALSE_POSITIVE\"}"))
                .andExpect(status().isNotFound());

        assertThat(auditLogRepository.findAll())
                .extracting("eventType")
                .contains("FEEDBACK_SUBMITTED");
    }
}
