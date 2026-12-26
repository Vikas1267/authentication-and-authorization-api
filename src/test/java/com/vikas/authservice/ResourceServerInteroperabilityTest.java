package com.vikas.authservice;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.security.JwkKeyService;
import com.vikas.authservice.security.RsaSigningKeyStrategy;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.client.TestRestTemplate;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.http.*;
import org.springframework.mock.env.MockEnvironment;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ResourceServerInteroperabilityTest {

    @LocalServerPort
    private int port;

    @Autowired
    private TestRestTemplate restTemplate;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void externalSpringResourceServerDecodesJwtViaLiveJwksEndpoint() throws Exception {
        String baseUrl = "http://localhost:" + port;

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        HttpEntity<String> loginEntity = new HttpEntity<>(
                "{\"username\":\"admin\",\"password\":\"Admin@123456!\"}",
                headers
        );

        ResponseEntity<String> loginResponse = restTemplate.postForEntity(
                baseUrl + "/auth/login",
                loginEntity,
                String.class
        );
        assertThat(loginResponse.getStatusCode()).isEqualTo(HttpStatus.OK);

        JsonNode body = objectMapper.readTree(loginResponse.getBody());
        String accessToken = body.at("/data/accessToken").asText();
        assertThat(accessToken).isNotBlank();

        // Simulate an external Spring Boot / polyglot backend fetching /.well-known/jwks.json over live HTTP
        JwtDecoder externalBackendDecoder = NimbusJwtDecoder
                .withJwkSetUri(baseUrl + "/.well-known/jwks.json")
                .build();

        Jwt decoded = externalBackendDecoder.decode(accessToken);
        assertThat(decoded.getIssuer().toString()).isEqualTo("http://localhost:8080");
        assertThat(decoded.getClaimAsString("username")).isEqualTo("admin");
        assertThat(decoded.getClaimAsStringList("roles")).contains("ROLE_ADMIN");
        assertThat(decoded.getClaimAsStringList("permissions")).contains("admin:dashboard", "users:write");
        assertThat(decoded.getHeaders().get("typ")).isEqualTo("JWT");
    }

    @Test
    void productionProfileFailsFastWithoutConfiguredRsaKeys() {
        AuthProperties props = new AuthProperties();
        MockEnvironment prodEnv = new MockEnvironment();
        prodEnv.setActiveProfiles("prod");

        JwkKeyService keyService = new JwkKeyService(props, prodEnv, java.util.List.of(new RsaSigningKeyStrategy()));
        assertThatThrownBy(keyService::init)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_PRIVATE_KEY_PEM");
    }
}
