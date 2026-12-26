package com.vikas.authservice.controller;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.security.JwkKeyService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@RestController
@RequestMapping("/.well-known")
@Tag(name = "OIDC & JWK Discovery", description = "Standard discovery and public key endpoints for polyglot backends and API gateways")
public class WellKnownController {

    private final JwkKeyService jwkKeyService;
    private final AuthProperties authProperties;

    public WellKnownController(JwkKeyService jwkKeyService, AuthProperties authProperties) {
        this.jwkKeyService = jwkKeyService;
        this.authProperties = authProperties;
    }

    @GetMapping(value = "/jwks.json", produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "JSON Web Key Set (JWKS)", description = "Public RSA signing keys used by external backends and gateways to verify JWT signatures locally")
    public ResponseEntity<Map<String, Object>> jwks() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(5, TimeUnit.MINUTES).cachePublic())
                .body(jwkKeyService.getPublicJwkSetJson());
    }

    @GetMapping(
            value = {"/openid-configuration", "/oauth-authorization-server"},
            produces = MediaType.APPLICATION_JSON_VALUE
    )
    @Operation(summary = "OpenID Connect & OAuth2 Authorization Server Metadata", description = "RFC 8414 / OIDC Discovery document")
    public ResponseEntity<Map<String, Object>> discoveryMetadata() {
        String issuer = authProperties.getJwt().getIssuer();
        if (issuer.endsWith("/")) {
            issuer = issuer.substring(0, issuer.length() - 1);
        }

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("issuer", authProperties.getJwt().getIssuer());
        metadata.put("authorization_endpoint", issuer + "/oauth2/authorize");
        metadata.put("token_endpoint", issuer + "/oauth2/token");
        metadata.put("userinfo_endpoint", issuer + "/oauth2/userinfo");
        metadata.put("jwks_uri", issuer + "/.well-known/jwks.json");
        metadata.put("introspection_endpoint", issuer + "/oauth2/introspect");
        metadata.put("revocation_endpoint", issuer + "/oauth2/revoke");
        metadata.put("scopes_supported", List.of("openid", "profile", "email", "introspect", "authorize"));
        metadata.put("response_types_supported", List.of("code"));
        metadata.put("grant_types_supported", List.of(
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:token-exchange"
        ));
        metadata.put("subject_types_supported", List.of("public"));
        metadata.put("id_token_signing_alg_values_supported", List.of(jwkKeyService.getJwsAlgorithm().getName()));
        metadata.put("token_endpoint_auth_methods_supported", List.of("client_secret_basic", "client_secret_post"));
        metadata.put("code_challenge_methods_supported", List.of("S256"));
        metadata.put("claims_supported", List.of("sub", "iss", "aud", "exp", "iat", "jti", "username", "email", "email_verified", "roles", "permissions", "scope"));

        return ResponseEntity.ok()
                .cacheControl(CacheControl.maxAge(10, TimeUnit.MINUTES).cachePublic())
                .body(metadata);
    }
}
