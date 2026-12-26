package com.vikas.authservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vikas.authservice.security.RateLimitFilter;
import com.vikas.authservice.service.TokenHashUtil;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class GatewayAndOAuth2IntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private RateLimitFilter rateLimitFilter;

    @BeforeEach
    void resetRateLimits() {
        rateLimitFilter.clearAll();
    }

    private String basicAuth(String clientId, String clientSecret) {
        String raw = clientId + ":" + clientSecret;
        return "Basic " + Base64.getEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .at("/data/accessToken").asText();
    }

    @Test
    void discoveryAndJwksEndpointsExposeConsistentMetadata() throws Exception {
        mockMvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.issuer").value("http://localhost:8080"))
                .andExpect(jsonPath("$.jwks_uri").value("http://localhost:8080/.well-known/jwks.json"))
                .andExpect(jsonPath("$.code_challenge_methods_supported[0]").value("S256"));

        mockMvc.perform(get("/.well-known/jwks.json"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.keys[0].kty").value("RSA"))
                .andExpect(jsonPath("$.keys[0].use").value("sig"))
                .andExpect(jsonPath("$.keys[0].d").doesNotExist());
    }

    @Test
    void clientCredentialsM2mTokenCannotAccessUserEndpoints() throws Exception {
        MvcResult res = mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .header("Authorization", basicAuth("demo-gateway", "gateway-dev-secret-change-me"))
                        .param("grant_type", "client_credentials")
                        .param("scope", "introspect authorize"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.refresh_token").doesNotExist())
                .andReturn();

        String m2mToken = objectMapper.readTree(res.getResponse().getContentAsString()).get("access_token").asText();

        // M2M service token must NOT access user or admin endpoints
        mockMvc.perform(get("/user/profile")
                        .header("Authorization", "Bearer " + m2mToken))
                .andExpect(status().isForbidden());
        mockMvc.perform(get("/admin/dashboard")
                        .header("Authorization", "Bearer " + m2mToken))
                .andExpect(status().isForbidden());
    }

    @Test
    void oauth2AuthorizationCodePkceFlowAndReplayProtection() throws Exception {
        String userToken = login("user", "User@123456!");
        String verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk-verifier-12345";
        String challenge = TokenHashUtil.pkceS256Challenge(verifier);

        // Issue code
        MvcResult authRes = mockMvc.perform(post("/oauth2/authorize")
                        .header("Authorization", "Bearer " + userToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {
                                  "clientId": "demo-spa",
                                  "redirectUri": "http://localhost:5173/callback",
                                  "codeChallenge": "%s",
                                  "codeChallengeMethod": "S256",
                                  "scope": "openid profile email",
                                  "state": "xyz123",
                                  "nonce": "nonce-999"
                                }
                                """.formatted(challenge)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.code").isNotEmpty())
                .andExpect(jsonPath("$.data.state").value("xyz123"))
                .andReturn();

        String code = objectMapper.readTree(authRes.getResponse().getContentAsString()).at("/data/code").asText();

        // Wrong PKCE verifier rejected
        mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("client_id", "demo-spa")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", "wrong-verifier"))
                .andExpect(status().isUnauthorized());

        // Correct PKCE verifier returns access, refresh, and id tokens
        MvcResult tokenRes = mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("client_id", "demo-spa")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", verifier))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.refresh_token").isNotEmpty())
                .andExpect(jsonPath("$.id_token").isNotEmpty())
                .andReturn();

        JsonNode tokens = objectMapper.readTree(tokenRes.getResponse().getContentAsString());
        String issuedAccessToken = tokens.get("access_token").asText();
        String issuedRefreshToken = tokens.get("refresh_token").asText();

        // UserInfo works with issued access token
        mockMvc.perform(get("/oauth2/userinfo")
                        .header("Authorization", "Bearer " + issuedAccessToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.preferred_username").value("user"));

        // Replaying the same authorization code fails and revokes the issued refresh family!
        mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("grant_type", "authorization_code")
                        .param("client_id", "demo-spa")
                        .param("code", code)
                        .param("redirect_uri", "http://localhost:5173/callback")
                        .param("code_verifier", verifier))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(post("/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"" + issuedRefreshToken + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void introspectionAndGatewayForwardAuthVerifyWorkForAnyBackend() throws Exception {
        String userToken = login("user", "User@123456!");
        String adminToken = login("admin", "Admin@123456!");
        String gatewayAuth = basicAuth("demo-gateway", "gateway-dev-secret-change-me");

        // Unauthenticated introspect denied
        mockMvc.perform(post("/auth/introspect")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("token", userToken))
                .andExpect(status().isUnauthorized());

        // Authenticated gateway introspects active token
        mockMvc.perform(post("/auth/introspect")
                        .header("Authorization", gatewayAuth)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("token", userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true))
                .andExpect(jsonPath("$.username").value("user"))
                .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));

        // Centralized policy check denies ROLE_ADMIN requirement for user, allows for admin
        mockMvc.perform(post("/auth/authorize-check")
                        .header("Authorization", gatewayAuth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"%s","requiredRoles":["ROLE_ADMIN"]}
                                """.formatted(userToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.authenticated").value(true))
                .andExpect(jsonPath("$.data.authorized").value(false));

        mockMvc.perform(post("/auth/authorize-check")
                        .header("Authorization", gatewayAuth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"token":"%s","requiredRoles":["ROLE_USER"],"requiredPermissions":["users:read"]}
                                """.formatted(adminToken)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.authorized").value(true));

        // Reverse-proxy ForwardAuth /auth/verify returns X-Auth-* headers on success, 403 on insufficient role
        MvcResult forwardOk = mockMvc.perform(get("/auth/verify")
                        .header("X-Client-Id", "demo-gateway")
                        .header("X-Client-Secret", "gateway-dev-secret-change-me")
                        .header("Authorization", "Bearer " + adminToken)
                        .header("X-Required-Roles", "ROLE_ADMIN")
                        .header("X-Required-Permissions", "admin:dashboard"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Auth-Username", "admin"))
                .andExpect(header().exists("X-Auth-User-Id"))
                .andReturn();
        assertThat(forwardOk.getResponse().getHeader("X-Auth-Roles")).contains("ROLE_ADMIN");

        mockMvc.perform(get("/auth/verify")
                        .header("X-Client-Id", "demo-gateway")
                        .header("X-Client-Secret", "gateway-dev-secret-change-me")
                        .header("Authorization", "Bearer " + userToken)
                        .header("X-Required-Roles", "ROLE_ADMIN"))
                .andExpect(status().isForbidden());

        // Revoking via /oauth2/revoke immediately causes introspect active=false and /auth/verify 401
        mockMvc.perform(post("/oauth2/revoke")
                        .header("Authorization", gatewayAuth)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("token", userToken))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/introspect")
                        .header("Authorization", gatewayAuth)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("token", userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(false))
                .andExpect(jsonPath("$.username").doesNotExist());

        mockMvc.perform(get("/auth/verify")
                        .header("X-Client-Id", "demo-gateway")
                        .header("X-Client-Secret", "gateway-dev-secret-change-me")
                        .header("Authorization", "Bearer " + userToken))
                .andExpect(status().isUnauthorized());
    }
}
