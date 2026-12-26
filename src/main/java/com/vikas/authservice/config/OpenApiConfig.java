package com.vikas.authservice.config;

import io.swagger.v3.oas.models.Components;
import io.swagger.v3.oas.models.OpenAPI;
import io.swagger.v3.oas.models.info.Contact;
import io.swagger.v3.oas.models.info.Info;
import io.swagger.v3.oas.models.security.SecurityRequirement;
import io.swagger.v3.oas.models.security.SecurityScheme;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class OpenApiConfig {

    @Bean
    public OpenAPI customOpenAPI() {
        return new OpenAPI()
                .info(new Info()
                        .title("Universal Authentication & Authorization API")
                        .version("2.0")
                        .description("Production-grade asymmetric JWT (RS256/PS256 + JWKS), OAuth2 (PKCE S256 & Client Credentials), "
                                + "RFC 7662 Token Introspection, Gateway ForwardAuth, Refresh Token Rotation with Reuse Detection, "
                                + "and Fine-Grained RBAC/Permission Microservice designed to sit between any Frontend and any Backend.")
                        .contact(new Contact().name("Vikas Indla")))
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
}
