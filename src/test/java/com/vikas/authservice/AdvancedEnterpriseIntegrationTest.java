package com.vikas.authservice;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.SignedJWT;
import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.config.SmartDataSourceConfig;
import com.vikas.authservice.security.*;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import javax.sql.DataSource;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
class AdvancedEnterpriseIntegrationTest {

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

    private String login(String username, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"username\":\"" + username + "\",\"password\":\"" + password + "\"}"))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .at("/data/accessToken").asText();
    }

    private String basicAuth(String clientId, String clientSecret) {
        return "Basic " + Base64.getEncoder().encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void smartDataSourceFallsBackToH2WhenPostgresUnreachableInAutoModeAndFailsFastInProd() throws Exception {
        AuthProperties props = new AuthProperties();
        props.getDatasource().setMode("auto");
        props.getDatasource().setFallbackToH2(true);
        props.getDatasource().getPostgres().setUrl("jdbc:postgresql://localhost:59999/authdb");
        props.getDatasource().getPostgres().setUsername("root");
        props.getDatasource().getPostgres().setPassword("root");
        props.getDatasource().getPostgres().setConnectTimeoutSeconds(1);

        SmartDataSourceConfig config = new SmartDataSourceConfig();
        DataSource fallbackDs = config.dataSource(props, new MockEnvironment());
        assertThat(config.getActiveEngine()).isEqualTo(SmartDataSourceConfig.ActiveDatabaseEngine.H2_FALLBACK);
        try (var conn = fallbackDs.getConnection()) {
            assertThat(conn.isValid(1)).isTrue();
        }
        if (fallbackDs instanceof AutoCloseable closeable) {
            closeable.close();
        }

        // Prod profile must fail fast rather than silently falling back to H2
        MockEnvironment prodEnv = new MockEnvironment();
        prodEnv.setActiveProfiles("prod");
        assertThatThrownBy(() -> config.dataSource(props, prodEnv))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("H2 fallback is disabled");
    }

    @Test
    void ecSigningStrategySupportsEs384SignAndVerify() throws Exception {
        AuthProperties props = new AuthProperties();
        props.getJwt().setAlgorithm("ES384");
        JwkKeyService ecKeyService = new JwkKeyService(
                props,
                new MockEnvironment(),
                List.of(new RsaSigningKeyStrategy(), new EcSigningKeyStrategy())
        );
        ecKeyService.init();

        JWK active = ecKeyService.getActiveSigningKey();
        assertThat(active).isInstanceOf(ECKey.class);
        assertThat(ecKeyService.getJwsAlgorithm().getName()).isEqualTo("ES384");

        JwtService ecJwtService = new JwtService(ecKeyService, props);
        com.vikas.authservice.entity.User u = new com.vikas.authservice.entity.User(
                "ecuser", "ec@example.com", "hash", "EC User", java.util.Set.of());
        String token = ecJwtService.generateUserAccessToken(u, null, null, null);
        SignedJWT parsed = SignedJWT.parse(token);
        assertThat(parsed.getHeader().getAlgorithm().getName()).isEqualTo("ES384");
        assertThat(ecJwtService.parseAndValidateAccessToken(token).username()).isEqualTo("ecuser");
    }

    @Test
    void rfc8693TokenExchangePropagatesIdentityWithActorClaimAndPreventsScopeEscalation() throws Exception {
        String userToken = login("user", "User@123456!");
        String backendAuth = basicAuth("demo-backend", "backend-dev-secret-change-me");

        // Downscoped token exchange succeeds with act claim and target audience
        MvcResult exchanged = mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .header("Authorization", backendAuth)
                        .param("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
                        .param("subject_token", userToken)
                        .param("subject_token_type", "urn:ietf:params:oauth:token-type:access_token")
                        .param("audience", "orders-api")
                        .param("scope", "profile:read"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andExpect(jsonPath("$.issued_token_type").value("urn:ietf:params:oauth:token-type:access_token"))
                .andExpect(jsonPath("$.scope").value("profile:read"))
                .andReturn();

        String delegatedJwt = objectMapper.readTree(exchanged.getResponse().getContentAsString())
                .get("access_token").asText();
        SignedJWT delegated = SignedJWT.parse(delegatedJwt);
        assertThat(delegated.getJWTClaimsSet().getAudience()).containsExactly("orders-api");
        assertThat(delegated.getJWTClaimsSet().getJSONObjectClaim("act")).containsEntry("sub", "client:demo-backend");

        // Scope escalation beyond original user scopes is rejected
        mockMvc.perform(post("/oauth2/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .header("Authorization", backendAuth)
                        .param("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange")
                        .param("subject_token", userToken)
                        .param("scope", "users:write"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.errorCode").value("INVALID_SCOPE"));
    }

    @Test
    void scopedServiceApiKeyAuthenticatesGatewayAndStopsWorkingWhenRevoked() throws Exception {
        String adminToken = login("admin", "Admin@123456!");
        String userToken = login("user", "User@123456!");

        MvcResult createdKeyRes = mockMvc.perform(post("/admin/api-keys")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"name\":\"Orders Python Backend\",\"scopes\":\"introspect authorize\",\"expiresInDays\":30}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.data.rawKey").value(org.hamcrest.Matchers.startsWith("ak_live_")))
                .andReturn();

        var createdData = objectMapper.readTree(createdKeyRes.getResponse().getContentAsString()).get("data");
        String rawApiKey = createdData.get("rawKey").asText();
        long keyId = createdData.at("/apiKey/id").asLong();

        // Authenticate backend gateway calls via X-Api-Key
        mockMvc.perform(post("/auth/introspect")
                        .header("X-Api-Key", rawApiKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + userToken + "\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.active").value(true));

        mockMvc.perform(get("/auth/verify")
                        .header("X-Api-Key", rawApiKey)
                        .header("Authorization", "Bearer " + userToken)
                        .header("X-Required-Roles", "ROLE_USER"))
                .andExpect(status().isOk())
                .andExpect(header().string("X-Auth-Username", "user"));

        // Revoke API key -> immediately rejected with 401
        mockMvc.perform(delete("/admin/api-keys/" + keyId)
                        .header("Authorization", "Bearer " + adminToken))
                .andExpect(status().isOk());

        mockMvc.perform(post("/auth/introspect")
                        .header("X-Api-Key", rawApiKey)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"token\":\"" + userToken + "\"}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void databaseUrlUriParserConvertsPaasPostgresUrlsAccurately() {
        AuthProperties props = new AuthProperties();
        props.getDatasource().setDatabaseUrl("postgresql://neonuser:p%40ssword%21@ep-host.neon.tech:5432/neondb?sslmode=require");

        SmartDataSourceConfig config = new SmartDataSourceConfig();
        var resolved = config.resolvePostgresTarget(props.getDatasource());

        assertThat(resolved.jdbcUrl()).isEqualTo("jdbc:postgresql://ep-host.neon.tech:5432/neondb?sslmode=require");
        assertThat(resolved.username()).isEqualTo("neonuser");
        assertThat(resolved.password()).isEqualTo("p@ssword!");
        assertThat(resolved.databaseName()).isEqualTo("neondb");
    }

    @Test
    void correlationIdSanitizesLogInjectionAndSelfDeactivationRevokesAccess() throws Exception {
        // Correlation ID sanitized & echoed in error response body
        mockMvc.perform(get("/user/profile")
                        .header("X-Request-Id", "req-123\r\nFAKE-LOG"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("X-Request-Id", "req-123FAKE-LOG"))
                .andExpect(jsonPath("$.requestId").value("req-123FAKE-LOG"));

        // Register disposable user and verify DELETE /user/account immediately invalidates access token
        mockMvc.perform(post("/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"username":"deluser","email":"deluser@example.com","password":"Strong@Password1"}
                                """))
                .andExpect(status().isCreated());
        String token = login("deluser", "Strong@Password1");

        mockMvc.perform(delete("/user/account")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"WrongPassword1!\"}"))
                .andExpect(status().isUnauthorized());

        mockMvc.perform(delete("/user/account")
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"Strong@Password1\"}"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/user/profile")
                        .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }
}
