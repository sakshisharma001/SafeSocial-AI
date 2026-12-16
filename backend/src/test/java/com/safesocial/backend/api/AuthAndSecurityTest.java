package com.safesocial.backend.api;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.safesocial.backend.domain.User;
import com.safesocial.backend.domain.UserRole;
import com.safesocial.backend.repository.AuditLogRepository;
import com.safesocial.backend.repository.UserRepository;
import com.safesocial.backend.security.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthAndSecurityTest {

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

    @Test
    void registerLoginAndMeFlowWorksWithAuditLogging() throws Exception {
        String registerPayload = """
                {
                  "email": "sakshi@example.com",
                  "password": "StrongPassword123!"
                }
                """;

        MvcResult regResult = mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerPayload))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.role").value("USER"))
                .andReturn();

        // Duplicate registration should return 409 Conflict
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(registerPayload))
                .andExpect(status().isConflict());

        // Login with valid credentials
        String loginPayload = """
                {
                  "email": "SAKSHI@example.com",
                  "password": "StrongPassword123!"
                }
                """;
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(loginPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.accessToken").isNotEmpty());

        // Extract token from register response and call /api/auth/me
        String body = regResult.getResponse().getContentAsString();
        String token = body.replaceAll(".*\"accessToken\":\"([^\"]+)\".*", "$1");

        mockMvc.perform(get("/api/auth/me")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("sakshi@example.com"))
                .andExpect(jsonPath("$.role").value("USER"));

        // Verify USER cannot access ADMIN endpoint (403 Forbidden)
        mockMvc.perform(get("/api/admin/audit-logs/recent")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());

        assertThat(auditLogRepository.findAll())
                .extracting("eventType")
                .contains("AUTH_REGISTER_SUCCESS", "AUTH_REGISTER_CONFLICT", "AUTH_LOGIN_SUCCESS");
    }

    @Test
    void invalidLoginAndUnauthenticatedAccessAreRejectedCleanly() throws Exception {
        mockMvc.perform(get("/api/auth/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Authentication required"));

        String badLogin = """
                {
                  "email": "nobody@example.com",
                  "password": "WrongPassword123"
                }
                """;
        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(badLogin))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid email or password"));
    }

    @Test
    void validationRejectsWeakPassword() throws Exception {
        String weakPayload = """
                {
                  "email": "bad-email",
                  "password": "123"
                }
                """;
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(weakPayload))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.fieldErrors.email").exists())
                .andExpect(jsonPath("$.fieldErrors.password").exists());
    }

    @Test
    void adminUserCanAccessAdminAuditLogs() throws Exception {
        User admin = userRepository.save(new User(
                "admin@safesocial.local",
                passwordEncoder.encode("AdminSecret123!"),
                UserRole.ADMIN
        ));
        String adminToken = jwtService.generateToken(admin);

        mockMvc.perform(get("/api/admin/audit-logs/recent")
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
    }
}
