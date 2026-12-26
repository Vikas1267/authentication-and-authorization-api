package com.vikas.authservice.controller;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.ApiResponse;
import com.vikas.authservice.dto.AuthorizeCheckRequest;
import com.vikas.authservice.dto.AuthorizeCheckResponse;
import com.vikas.authservice.security.ClientAuthHelper;
import com.vikas.authservice.service.TokenIntrospectionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

@RestController
@RequestMapping("/auth")
@Tag(name = "Backend & Gateway Verification", description = "RFC 7662 introspection, policy checks, and reverse-proxy ForwardAuth for any backend or gateway")
public class GatewayController {

    private final TokenIntrospectionService tokenIntrospectionService;
    private final ClientAuthHelper clientAuthHelper;
    private final AuthProperties authProperties;

    public GatewayController(
            TokenIntrospectionService tokenIntrospectionService,
            ClientAuthHelper clientAuthHelper,
            AuthProperties authProperties
    ) {
        this.tokenIntrospectionService = tokenIntrospectionService;
        this.clientAuthHelper = clientAuthHelper;
        this.authProperties = authProperties;
    }

    @PostMapping(value = "/introspect", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    @SecurityRequirement(name = "ClientBasicAuth")
    @SecurityRequirement(name = "ApiKeyAuth")
    @Operation(summary = "RFC 7662 Token Introspection (Form)", description = "Requires confidential ServiceClient auth or scoped X-Api-Key")
    public ResponseEntity<Map<String, Object>> introspectForm(
            @RequestParam("token") String token,
            @RequestParam(value = "token_type_hint", required = false) String tokenTypeHint,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            HttpServletRequest httpRequest
    ) {
        clientAuthHelper.requireServiceCallerWithScope(httpRequest, clientId, clientSecret, "introspect");
        return ResponseEntity.ok(tokenIntrospectionService.introspect(token, tokenTypeHint));
    }

    @PostMapping(value = "/introspect", consumes = MediaType.APPLICATION_JSON_VALUE)
    @SecurityRequirement(name = "ClientBasicAuth")
    @SecurityRequirement(name = "ApiKeyAuth")
    @Operation(summary = "Token Introspection (JSON)", description = "Requires confidential ServiceClient auth or scoped X-Api-Key")
    public ResponseEntity<Map<String, Object>> introspectJson(
            @RequestBody Map<String, String> body,
            HttpServletRequest httpRequest
    ) {
        clientAuthHelper.requireServiceCallerWithScope(httpRequest, null, null, "introspect");
        return ResponseEntity.ok(tokenIntrospectionService.introspect(
                body != null ? body.get("token") : null,
                body != null ? body.get("token_type_hint") : null
        ));
    }

    @PostMapping("/authorize-check")
    @SecurityRequirement(name = "ClientBasicAuth")
    @SecurityRequirement(name = "ApiKeyAuth")
    @Operation(summary = "Centralized Backend Authorization Policy Check", description = "Backends call this with ServiceClient auth or X-Api-Key to evaluate token, revocation, audience, roles, permissions, and scopes")
    public ResponseEntity<ApiResponse<AuthorizeCheckResponse>> authorizeCheck(
            @RequestBody AuthorizeCheckRequest request,
            HttpServletRequest httpRequest
    ) {
        clientAuthHelper.requireServiceCallerWithScope(httpRequest, null, null, "authorize");
        if (request.getToken() == null || request.getToken().isBlank()) {
            request.setToken(httpRequest.getHeader("X-Access-Token"));
        }
        AuthorizeCheckResponse result = tokenIntrospectionService.authorizeCheck(request);
        return ResponseEntity.ok(ApiResponse.ok("Authorization evaluated", result));
    }

    @GetMapping("/verify")
    @SecurityRequirement(name = "ApiKeyAuth")
    @Operation(summary = "Reverse Proxy / API Gateway ForwardAuth Verification", description = "For Nginx auth_request / Traefik ForwardAuth / Envoy ext_authz")
    public ResponseEntity<ApiResponse<AuthorizeCheckResponse>> verifyGateway(
            @RequestHeader(value = "X-Access-Token", required = false) String xAccessToken,
            @RequestHeader(value = "X-Required-Roles", required = false) String requiredRolesHeader,
            @RequestHeader(value = "X-Required-Permissions", required = false) String requiredPermissionsHeader,
            @RequestHeader(value = "X-Required-Audience", required = false) String requiredAudience,
            HttpServletRequest httpRequest
    ) {
        if (authProperties.getSecurity().isGatewayRequireClientAuth()) {
            clientAuthHelper.requireServiceCallerWithScope(httpRequest, null, null, "authorize");
        }

        String token = (xAccessToken != null && !xAccessToken.isBlank())
                ? xAccessToken.trim()
                : extractBearerToken(httpRequest);

        AuthorizeCheckRequest checkReq = new AuthorizeCheckRequest();
        checkReq.setToken(token);
        checkReq.setAudience(requiredAudience);
        checkReq.setRequiredRoles(splitCsvHeader(requiredRolesHeader));
        checkReq.setRequiredPermissions(splitCsvHeader(requiredPermissionsHeader));

        AuthorizeCheckResponse decision = tokenIntrospectionService.authorizeCheck(checkReq);
        if (!decision.authenticated()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(ApiResponse.error(decision.reason(), "UNAUTHORIZED", "/auth/verify"));
        }
        if (!decision.authorized()) {
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(ApiResponse.error(decision.reason(), "ACCESS_DENIED", "/auth/verify"));
        }

        return ResponseEntity.ok()
                .header("X-Auth-User-Id", decision.subject())
                .header("X-Auth-Username", decision.username() != null ? decision.username() : decision.subject())
                .header("X-Auth-Subject-Type", decision.subjectType())
                .header("X-Auth-Roles", String.join(",", decision.roles()))
                .header("X-Auth-Permissions", String.join(",", decision.permissions()))
                .body(ApiResponse.ok("Request authorized", decision));
    }

    private String extractBearerToken(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7).trim();
        }
        return null;
    }

    private List<String> splitCsvHeader(String header) {
        if (header == null || header.isBlank()) {
            return null;
        }
        return Arrays.stream(header.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }
}
