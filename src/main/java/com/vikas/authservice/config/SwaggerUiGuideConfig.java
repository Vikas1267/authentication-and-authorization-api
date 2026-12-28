package com.vikas.authservice.config;

import jakarta.servlet.http.HttpServletRequest;
import org.springdoc.core.properties.SwaggerUiConfigProperties;
import org.springdoc.core.properties.SwaggerUiOAuthProperties;
import org.springdoc.core.providers.ObjectMapperProvider;
import org.springdoc.webmvc.ui.SwaggerIndexPageTransformer;
import org.springdoc.webmvc.ui.SwaggerIndexTransformer;
import org.springdoc.webmvc.ui.SwaggerWelcomeCommon;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.io.Resource;
import org.springframework.web.servlet.resource.ResourceTransformerChain;
import org.springframework.web.servlet.resource.TransformedResource;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

/**
 * Injects the mobile viewport meta tag and local guide stylesheet/script into Swagger UI
 * without inline scripts so Content-Security-Policy remains strict ("default-src 'self'").
 */
@Configuration
@ConditionalOnProperty(name = "springdoc.swagger-ui.enabled", havingValue = "true", matchIfMissing = true)
public class SwaggerUiGuideConfig {

    @Bean
    public SwaggerIndexTransformer swaggerIndexTransformer(
            SwaggerUiConfigProperties swaggerUiConfig,
            SwaggerUiOAuthProperties swaggerUiOAuthConfig,
            SwaggerWelcomeCommon swaggerWelcomeCommon,
            ObjectMapperProvider objectMapperProvider
    ) {
        return new SwaggerIndexPageTransformer(
                swaggerUiConfig,
                swaggerUiOAuthConfig,
                swaggerWelcomeCommon,
                objectMapperProvider
        ) {
            @Override
            public Resource transform(
                    HttpServletRequest request,
                    Resource resource,
                    ResourceTransformerChain transformationChain
            ) throws IOException {
                Resource transformed = super.transform(request, resource, transformationChain);
                String filename = transformed.getFilename();
                boolean isIndex = "index.html".equals(filename)
                        || (request.getRequestURI() != null && request.getRequestURI().endsWith("/swagger-ui/index.html"));
                if (isIndex) {
                    String html = new String(transformed.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
                    boolean updated = false;
                    if (!html.contains("name=\"viewport\"") && !html.contains("name='viewport'")) {
                        html = html.replace(
                                "<head>",
                                "<head>\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\" />"
                        );
                        updated = true;
                    }
                    if (!html.contains("/swagger-guide.js")) {
                        html = html.replace(
                                "</body>",
                                "  <link rel=\"stylesheet\" href=\"/swagger-custom.css\" />\n"
                                        + "  <script src=\"/swagger-guide.js\" defer></script>\n"
                                        + "</body>"
                        );
                        updated = true;
                    }
                    if (updated) {
                        return new TransformedResource(transformed, html.getBytes(StandardCharsets.UTF_8));
                    }
                }
                return transformed;
            }
        };
    }
}
