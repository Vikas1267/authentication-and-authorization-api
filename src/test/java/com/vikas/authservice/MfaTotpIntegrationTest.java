package com.vikas.authservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vikas.authservice.security.RateLimitFilter;
import com.vikas.authservice.service.TotpService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class MfaTotpIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private TotpService totpService;

    @Autowired
    private RateLimitFilter rateLimitFilter;

    @BeforeEach
    void resetRateLimits() {
        rateLimitFilter.clearAll();
    }

    @Test
    void fullTotpMfaEnrollmentTwoStepLoginReplayDefenseAndRecoveryCodeFlow() throws Exception {
        // Register dedicated MFA test user
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"mfauser","email":"mfauser@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isCreated());

        MvcResult initialLogin = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mfauser\",\"password\":\"Strong@Password1\"}"))
                .andExpect(status().isOk())
                .andReturn();

        String accessToken = objectMapper.readTree(initialLogin.getResponse().getContentAsString())
                .at("/data/accessToken").asText();

        // Setup MFA
        MvcResult setupRes = mockMvc.perform(post("/auth/mfa/setup")
                        .header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.secret").isNotEmpty())
                .andExpect(jsonPath("$.data.otpauthUri").value(org.hamcrest.Matchers.startsWith("otpauth://totp/")))
                .andReturn();

        String base32Secret = objectMapper.readTree(setupRes.getResponse().getContentAsString())
                .at("/data/secret").asText();

        // Enable MFA with current password + valid TOTP code (using T - 60s so next step T is unused!)
        Instant earlierWindow = Instant.now().minusSeconds(30);
        String firstCode = totpService.generateCodeForTime(base32Secret, earlierWindow);

        MvcResult enableRes = mockMvc.perform(post("/auth/mfa/enable")
                        .header("Authorization", "Bearer " + accessToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"currentPassword":"Strong@Password1","code":"%s"}
                                """.formatted(firstCode)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.mfaEnabled").value(true))
                .andExpect(jsonPath("$.data.recoveryCodes.length()").value(8))
                .andReturn();

        JsonNode recoveryCodes = objectMapper.readTree(enableRes.getResponse().getContentAsString())
                .at("/data/recoveryCodes");
        String recoveryCode1 = recoveryCodes.get(0).asText();

        // Step 1 of two-step login returns mfaRequired=true and mfaToken ONLY (no accessToken/refreshToken!)
        MvcResult mfaChallengeRes = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mfauser\",\"password\":\"Strong@Password1\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.mfaRequired").value(true))
                .andExpect(jsonPath("$.data.mfaToken").isNotEmpty())
                .andExpect(jsonPath("$.data.accessToken").doesNotExist())
                .andExpect(cookie().doesNotExist("refresh_token"))
                .andReturn();

        String mfaToken = objectMapper.readTree(mfaChallengeRes.getResponse().getContentAsString())
                .at("/data/mfaToken").asText();

        // Pre-auth boundary: mfaToken MUST NOT access protected endpoints!
        mockMvc.perform(get("/user/profile")
                        .header("Authorization", "Bearer " + mfaToken))
                .andExpect(status().isUnauthorized());

        // Replaying the same TOTP step used during enable is rejected!
        mockMvc.perform(post("/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"mfaToken":"%s","code":"%s"}
                                """.formatted(mfaToken, firstCode)))
                .andExpect(status().isUnauthorized());

        // Submitting the current-window TOTP code succeeds and issues full tokens + cookie!
        String currentCode = totpService.generateCodeForTime(base32Secret, Instant.now());
        MvcResult mfaCompleteRes = mockMvc.perform(post("/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"mfaToken":"%s","code":"%s"}
                                """.formatted(mfaToken, currentCode)))
                .andExpect(status().isOk())
                .andExpect(cookie().httpOnly("refresh_token", true))
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").isNotEmpty())
                .andExpect(jsonPath("$.data.user.mfaEnabled").value(true))
                .andReturn();

        String fullAccessToken = objectMapper.readTree(mfaCompleteRes.getResponse().getContentAsString())
                .at("/data/accessToken").asText();
        assertThat(fullAccessToken).isNotBlank();

        // Reusing already-consumed mfaToken is rejected!
        mockMvc.perform(post("/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"mfaToken":"%s","code":"%s"}
                                """.formatted(mfaToken, currentCode)))
                .andExpect(status().isUnauthorized());

        // Second login verified using a single-use recovery code
        MvcResult mfaChallenge2 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mfauser\",\"password\":\"Strong@Password1\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String mfaToken2 = objectMapper.readTree(mfaChallenge2.getResponse().getContentAsString())
                .at("/data/mfaToken").asText();

        mockMvc.perform(post("/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"mfaToken":"%s","code":"%s"}
                                """.formatted(mfaToken2, recoveryCode1)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty());

        // Replaying the consumed single-use recovery code fails!
        MvcResult mfaChallenge3 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"mfauser\",\"password\":\"Strong@Password1\"}"))
                .andExpect(status().isOk())
                .andReturn();
        String mfaToken3 = objectMapper.readTree(mfaChallenge3.getResponse().getContentAsString())
                .at("/data/mfaToken").asText();

        mockMvc.perform(post("/auth/mfa/verify")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"mfaToken":"%s","code":"%s"}
                                """.formatted(mfaToken3, recoveryCode1)))
                .andExpect(status().isUnauthorized());
    }
}
