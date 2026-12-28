package com.vikas.authservice.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.ExternalDocumentation;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import io.swagger.v3.oas.models.tags.Tag;
import org.springdoc.core.customizers.OpenApiCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@Configuration
public class OpenApiConfig {

        private static final List<Tag> ORDERED_TAGS = List.of(
                        new Tag().name("Authentication & Sessions")
                                        .description("Start here: registration, login, refresh rotation, logout, and active session management"),
                        new Tag().name("Multi-Factor Authentication (TOTP MFA)")
                                        .description("RFC 6238 TOTP setup, verification, recovery codes, and MFA lifecycle"),
                        new Tag().name("User Profile")
                                        .description("Authenticated user profile endpoints"),
                        new Tag().name("Account Recovery & Verification")
                                        .description("Password management, forgot/reset password, and email verification"),
                        new Tag().name("OAuth 2.0 / OIDC Endpoints")
                                        .description("Authorization Code + PKCE (S256), Client Credentials (M2M), Refresh Token, RFC 8693 Token Exchange, Introspection, Revocation, and UserInfo"),
                        new Tag().name("Backend & Gateway Verification")
                                        .description("RFC 7662 introspection, policy checks, and reverse-proxy ForwardAuth for any backend or gateway"),
                        new Tag().name("OIDC & JWK Discovery")
                                        .description("Standard discovery and public key endpoints for polyglot backends and API gateways"),
                        new Tag().name("Health")
                                        .description("Service liveness and readiness probe"),
                        new Tag().name("Protected Sample Endpoints")
                                        .description("Convenience endpoints for verifying JWT authentication and role enforcement"),
                        new Tag().name("Admin & Governance")
                                        .description("RBAC user management, role/permission creation, OAuth2 client registration, key rotation, and security audit logs"));

        @Bean
        public OpenAPI customOpenAPI() {
                String quickStart = """
                                Asymmetric JWT (`RS256`/`PS256`/`ES384` + JWKS), OAuth 2.0 (`PKCE S256` & `client_credentials`), TOTP MFA, Refresh Token Rotation, Gateway ForwardAuth, and RBAC service built to sit between any Frontend and any Backend.

                                ### Quick Start: How to Test in 4 Steps
                                1. **Register** -> Open **`Authentication & Sessions`** -> **`POST /auth/register`** -> **`Try it out`** -> **`Execute`** *(a valid sample request is already pre-filled)*.
                                2. **Log in** -> Open **`POST /auth/login`** -> **`Try it out`** -> **`Execute`** -> copy `data.accessToken` from the response.
                                3. **Authorize** -> Click the green **`Authorize`** button on the right, paste **only your `accessToken`** under `BearerAuthentication`, and click **`Authorize`** -> **`Close`**.
                                4. **Test Protected APIs** -> Run **`GET /auth/me`**, **`GET /user/profile`**, **`GET /auth/sessions`**, or **`POST /auth/mfa/setup`**.
                                """;

                return new OpenAPI()
                                .info(new Info()
                                                .title("Universal Authentication & Authorization API")
                                                .version("2.0")
                                                .description(quickStart)
                                                .contact(new Contact().name("Vikas Indla")))
                                .externalDocs(new ExternalDocumentation()
                                                .description("Open Step-by-Step Interactive Guide (/how-to-use.html)")
                                                .url("/how-to-use.html"))
                                .tags(new ArrayList<>(ORDERED_TAGS))
                                .addSecurityItem(new SecurityRequirement().addList("BearerAuthentication"))
                                .components(new Components()
                                                .addSecuritySchemes("BearerAuthentication", new SecurityScheme()
                                                                .name("BearerAuthentication")
                                                                .type(SecurityScheme.Type.HTTP)
                                                                .scheme("bearer")
                                                                .bearerFormat("JWT"))
                                                .addSecuritySchemes("ClientBasicAuth", new SecurityScheme()
                                                                .name("ClientBasicAuth")
                                                                .type(SecurityScheme.Type.HTTP)
                                                                .scheme("basic"))
                                                .addSecuritySchemes("ApiKeyAuth", new SecurityScheme()
                                                                .name("X-Api-Key")
                                                                .type(SecurityScheme.Type.APIKEY)
                                                                .in(SecurityScheme.In.HEADER)));
        }

        @Bean
        public OpenApiCustomizer orderedTagsCustomizer() {
                return openApi -> {
                        Map<String, Tag> byName = new LinkedHashMap<>();
                        for (Tag t : ORDERED_TAGS) {
                                byName.put(t.getName(), t);
                        }
                        if (openApi.getTags() != null) {
                                for (Tag scanned : openApi.getTags()) {
                                        byName.putIfAbsent(scanned.getName(), scanned);
                                }
                        }
                        openApi.setTags(new ArrayList<>(byName.values()));
                };
        }
}
