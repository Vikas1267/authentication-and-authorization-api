package com.vikas.authservice.controller;

import com.vikas.authservice.config.SmartDataSourceConfig;
import com.vikas.authservice.security.JwkKeyService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@Tag(name = "Health", description = "Service liveness and readiness probe")
public class HealthController {

    private final JdbcTemplate jdbcTemplate;
    private final JwkKeyService jwkKeyService;
    private final SmartDataSourceConfig smartDataSourceConfig;

    public HealthController(
            JdbcTemplate jdbcTemplate,
            JwkKeyService jwkKeyService,
            SmartDataSourceConfig smartDataSourceConfig
    ) {
        this.jdbcTemplate = jdbcTemplate;
        this.jwkKeyService = jwkKeyService;
        this.smartDataSourceConfig = smartDataSourceConfig;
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
