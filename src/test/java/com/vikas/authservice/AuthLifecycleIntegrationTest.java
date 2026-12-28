package com.vikas.authservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vikas.authservice.security.RateLimitFilter;
import com.vikas.authservice.service.NotificationService;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AuthLifecycleIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private RateLimitFilter rateLimitFilter;

    @MockitoSpyBean
    private NotificationService notificationService;

    @BeforeEach
    void resetRateLimits() {
        rateLimitFilter.clearAll();
    }

    @Test
    void healthEndpointReportsDatabaseAndKeysReady() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.endpoints.jwks").exists());

        mockMvc.perform(get("/").header("Accept", "text/html,application/xhtml+xml"))
                .andExpect(status().isFound())
                .andExpect(header().string("Location", "/swagger-ui/index.html"));

        mockMvc.perform(get("/favicon.ico"))
                .andExpect(status().isNoContent());

        mockMvc.perform(get("/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.database").value("UP"))
                .andExpect(jsonPath("$.signingKeys").value("READY"));

        mockMvc.perform(get("/actuator/health/liveness"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));

        mockMvc.perform(get("/how-to-use.html"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/swagger-guide.js"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("name=\"viewport\"")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("/swagger-custom.css")))
                .andExpect(content().string(org.hamcrest.Matchers.containsString("/swagger-guide.js")));

        mockMvc.perform(get("/swagger-guide.js"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.containsString("How to Test")))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("auth-guide-banner"))))
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("auth-guide-topbar-btn"))));

        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(content().string(org.hamcrest.Matchers.not(org.hamcrest.Matchers.containsString("externalDocs"))));

        mockMvc.perform(get("/v3/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tags[0].name").value("Authentication & Sessions"))
                .andExpect(jsonPath("$.tags.length()").value(10));
    }

    @Test
    void registrationRejectsWeakPasswordAndDuplicateAccount() throws Exception {
        // Weak breached password
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"weakuser","email":"weak@example.com","password":"password123"}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.success").value(false));

        // Valid registration
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"VikUser1","email":"VikUser1@Example.com","password":"Strong@Password1","fullName":"Vikas User"}
                                """))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.success").value(true))
                .andExpect(jsonPath("$.data.username").value("vikuser1"))
                .andExpect(jsonPath("$.data.email").value("vikuser1@example.com"))
                .andExpect(jsonPath("$.data.roles[0]").value("ROLE_USER"));

        // Duplicate username/email returns 409 Conflict
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"vikuser1","email":"other@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.errorCode").value("CONFLICT"));
    }

    @Test
    void loginSetsCookieRotatesTokensAndDetectsReuse() throws Exception {
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"rotuser","email":"rotuser@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isCreated());

        // Login with email
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"usernameOrEmail":"rotuser@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(cookie().httpOnly("refresh_token", true))
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").isNotEmpty())
                .andReturn();

        JsonNode loginJson = objectMapper.readTree(loginResult.getResponse().getContentAsString());
        String firstRefresh = loginJson.at("/data/refreshToken").asText();

        // Rotate refresh token
        MvcResult refreshResult = mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + firstRefresh + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty())
                .andExpect(jsonPath("$.data.refreshToken").isNotEmpty())
                .andReturn();

        String secondRefresh = objectMapper.readTree(refreshResult.getResponse().getContentAsString())
                .at("/data/refreshToken").asText();
        assertThat(secondRefresh).isNotEqualTo(firstRefresh);

        // Replaying the already-rotated firstRefresh triggers reuse detection and revokes the family
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + firstRefresh + "\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.errorCode").value("REFRESH_TOKEN_REUSE_DETECTED"));

        // Even the newly issued secondRefresh is now invalidated because the entire family was compromised
        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + secondRefresh + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void cookieTransportModeAndCsrfOriginValidation() throws Exception {
        MvcResult loginResult = mockMvc.perform(post("/auth/login")
                        .header("X-Token-Transport", "cookie")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"user","password":"User@123456!"}
                                """))
                .andExpect(status().isOk())
                .andExpect(cookie().exists("refresh_token"))
                .andExpect(jsonPath("$.data.refreshToken").doesNotExist())
                .andReturn();

        Cookie refreshCookie = loginResult.getResponse().getCookie("refresh_token");
        assertThat(refreshCookie).isNotNull();

        // Evil origin blocked on cookie-based refresh
        mockMvc.perform(post("/auth/refresh")
                        .header("Origin", "https://evil.example.com")
                        .cookie(refreshCookie))
                .andExpect(status().isForbidden());

        // Allowed origin succeeds
        mockMvc.perform(post("/auth/refresh")
                        .header("Origin", "http://localhost:3000")
                        .header("X-Token-Transport", "cookie")
                        .cookie(refreshCookie))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty());
    }

    @Test
    void logoutImmediatelyRevokesAccessTokenAndLogoutAllKillsAllSessions() throws Exception {
        MvcResult login1 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"user","password":"User@123456!"}
                                """))
                .andExpect(status().isOk())
                .andReturn();
        MvcResult login2 = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"user","password":"User@123456!"}
                                """))
                .andExpect(status().isOk())
                .andReturn();

        JsonNode j1 = objectMapper.readTree(login1.getResponse().getContentAsString()).get("data");
        JsonNode j2 = objectMapper.readTree(login2.getResponse().getContentAsString()).get("data");

        String access1 = j1.get("accessToken").asText();
        String refresh1 = j1.get("refreshToken").asText();
        String access2 = j2.get("accessToken").asText();

        // Both sessions appear in /auth/sessions
        mockMvc.perform(get("/auth/sessions")
                        .header("Authorization", "Bearer " + access1))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.length()").value(org.hamcrest.Matchers.greaterThanOrEqualTo(2)));

        // Logout session 1
        mockMvc.perform(post("/auth/logout")
                        .header("Authorization", "Bearer " + access1)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + refresh1 + "\"}"))
                .andExpect(status().isOk())
                .andExpect(header().string("Clear-Site-Data", "\"cookies\", \"storage\""));

        // Access token 1 is denied immediately via the jti denylist
        mockMvc.perform(get("/auth/me")
                        .header("Authorization", "Bearer " + access1))
                .andExpect(status().isUnauthorized());

        // Session 2 still works until logout-all
        mockMvc.perform(get("/auth/me")
                        .header("Authorization", "Bearer " + access2))
                .andExpect(status().isOk());

        // Logout-all invalidates session 2 access & refresh tokens immediately
        mockMvc.perform(post("/auth/logout-all")
                        .header("Authorization", "Bearer " + access2))
                .andExpect(status().isOk());

        mockMvc.perform(get("/auth/me")
                        .header("Authorization", "Bearer " + access2))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void failedLoginLockoutAndConstantErrorAntiEnumeration() throws Exception {
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"locktest","email":"locktest@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isCreated());

        // Missing user returns generic 401
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"doesnotexist","password":"Strong@Password1"}
                                """))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Invalid username or password"));

        // 4 bad attempts return 401, 5th attempt locks account with 423 Locked
        for (int i = 0; i < 4; i++) {
            mockMvc.perform(post("/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content("""
                                    {"username":"locktest","password":"WrongPassword1!"}
                                    """))
                    .andExpect(status().isUnauthorized());
        }

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"locktest","password":"WrongPassword1!"}
                                """))
                .andExpect(status().isLocked())
                .andExpect(jsonPath("$.errorCode").value("ACCOUNT_LOCKED"));

        // Even with the right password, locked account stays locked
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"locktest","password":"Strong@Password1"}
                                """))
                .andExpect(status().isLocked());
    }

    @Test
    void passwordResetAndEmailVerificationFlowsWorkEndToEnd() throws Exception {
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"resetuser","email":"resetuser@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isCreated());

        ArgumentCaptor<String> verifyCaptor = ArgumentCaptor.forClass(String.class);
        verify(notificationService, timeout(2000).atLeastOnce())
                .sendEmailVerification(eq("resetuser@example.com"), eq("resetuser"), verifyCaptor.capture());

        mockMvc.perform(post("/auth/verify-email")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + verifyCaptor.getValue() + "\"}"))
                .andExpect(status().isOk());

        // Forgot password returns 200 even for unknown emails
        mockMvc.perform(post("/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"nobody@example.com\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/forgot-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"resetuser@example.com\"}"))
                .andExpect(status().isOk());

        ArgumentCaptor<String> resetCaptor = ArgumentCaptor.forClass(String.class);
        verify(notificationService, timeout(2000).atLeastOnce())
                .sendPasswordReset(eq("resetuser@example.com"), eq("resetuser"), resetCaptor.capture());

        mockMvc.perform(post("/auth/reset-password")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + resetCaptor.getValue() + "\",\"newPassword\":\"BrandNew@Pass99\"}"))
                .andExpect(status().isOk());

        // Old password fails, new password succeeds and emailVerified is true
        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"resetuser\",\"password\":\"Strong@Password1\"}"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"resetuser\",\"password\":\"BrandNew@Pass99\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.user.emailVerified").value(true));
    }
}
