package com.vikas.authservice.controller;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.config.SmartDataSourceConfig;
import com.vikas.authservice.security.JwkKeyService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestHeader;
import org.springframework.web.bind.annotation.RestController;

import java.net.URI;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@Tag(name = "Health", description = "Service liveness and readiness probe")
public class HealthController {

    private final JdbcTemplate jdbcTemplate;
    private final JwkKeyService jwkKeyService;
    private final SmartDataSourceConfig smartDataSourceConfig;
    private final AuthProperties authProperties;
    private final boolean swaggerUiEnabled;

    public HealthController(
            JdbcTemplate jdbcTemplate,
            JwkKeyService jwkKeyService,
            SmartDataSourceConfig smartDataSourceConfig,
            AuthProperties authProperties,
            @Value("${springdoc.swagger-ui.enabled:true}") boolean swaggerUiEnabled
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.jwkKeyService = jwkKeyService;
        this.smartDataSourceConfig = smartDataSourceConfig;
        this.authProperties = authProperties;
        this.swaggerUiEnabled = swaggerUiEnabled;
    }

    @GetMapping("/")
    @Operation(summary = "Service overview and discovery links (redirects browsers to Swagger UI when enabled)")
    public ResponseEntity<?> index(
            @RequestHeader(value = HttpHeaders.ACCEPT, required = false) String acceptHeader
    ) {
        if (swaggerUiEnabled && acceptHeader != null && acceptHeader.contains("text/html")) {
            return ResponseEntity.status(HttpStatus.FOUND)
                    .location(URI.create("/swagger-ui/index.html"))
                    .build();
        }

        String baseUrl = authProperties.getJwt().getIssuer();
        if (baseUrl.endsWith("/")) {
            baseUrl = baseUrl.substring(0, baseUrl.length() - 1);
        }

        Map<String, String> endpoints = new LinkedHashMap<>();
        endpoints.put("health", baseUrl + "/health");
        endpoints.put("liveness", baseUrl + "/actuator/health/liveness");
        endpoints.put("openidConfiguration", baseUrl + "/.well-known/openid-configuration");
        endpoints.put("jwks", baseUrl + "/.well-known/jwks.json");
        if (swaggerUiEnabled) {
            endpoints.put("swaggerUi", baseUrl + "/swagger-ui/index.html");
            endpoints.put("howToUse", baseUrl + "/how-to-use.html");
        }

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("service", "Universal Authentication & Authorization API");
        body.put("version", "2.0");
        body.put("status", "UP");
        body.put("issuer", authProperties.getJwt().getIssuer());
        body.put("endpoints", endpoints);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_JSON)
                .body(body);
    }

    @GetMapping("/favicon.ico")
    @Operation(hidden = true)
    public ResponseEntity<Void> favicon() {
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/health")
    @Operation(summary = "Health and readiness status")
    public ResponseEntity<Map<String, Object>> health() {
        boolean dbUp;
        try {
            jdbcTemplate.queryForObject("SELECT 1", Integer.class);
            dbUp = true;
        } catch (Exception e) {
            dbUp = false;
        }

        boolean keysReady = jwkKeyService.getActiveSigningKey() != null;
        boolean healthy = dbUp && keysReady;

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("status", healthy ? "UP" : "DOWN");
        body.put("database", dbUp ? "UP" : "DOWN");
        body.put("databaseEngine", smartDataSourceConfig.getActiveEngine().name());
        body.put("signingKeys", keysReady ? "READY" : "UNAVAILABLE");
        body.put("timestamp", Instant.now());

        return ResponseEntity.status(healthy ? HttpStatus.OK : HttpStatus.SERVICE_UNAVAILABLE).body(body);
    }
}
