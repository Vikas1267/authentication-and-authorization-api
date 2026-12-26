package com.vikas.authservice.security;

import com.vikas.authservice.entity.ApiKey;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.exception.AuthExceptions.ForbiddenException;
import com.vikas.authservice.exception.AuthExceptions.InvalidClientException;
import com.vikas.authservice.service.ApiKeyService;
import com.vikas.authservice.service.ServiceClientService;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;

@Component
public class ClientAuthHelper {

    public record ClientCredentials(String clientId, String clientSecret) {}

    private final ServiceClientService serviceClientService;
    private final ApiKeyService apiKeyService;

    public ClientAuthHelper(ServiceClientService serviceClientService, ApiKeyService apiKeyService) {
        this.serviceClientService = serviceClientService;
        this.apiKeyService = apiKeyService;
    }

    public ClientCredentials extractCredentials(HttpServletRequest request, String formClientId, String formClientSecret) {
        String authHeader = request.getHeader("Authorization");
        if (authHeader != null && authHeader.startsWith("Basic ")) {
            try {
                byte[] decoded = Base64.getDecoder().decode(authHeader.substring(6).trim());
                String pair = new String(decoded, StandardCharsets.UTF_8);
                int idx = pair.indexOf(':');
                if (idx > 0) {
                    return new ClientCredentials(pair.substring(0, idx), pair.substring(idx + 1));
                }
            } catch (IllegalArgumentException e) {
                throw new InvalidClientException("Malformed Basic authentication header");
            }
        }

        String headerClientId = request.getHeader("X-Client-Id");
        String headerClientSecret = request.getHeader("X-Client-Secret");
        if (headerClientId != null && !headerClientId.isBlank()) {
            return new ClientCredentials(headerClientId.trim(), headerClientSecret);
        }

        if (formClientId != null && !formClientId.isBlank()) {
            return new ClientCredentials(formClientId.trim(), formClientSecret);
        }

        return new ClientCredentials(null, null);
    }

    public ServiceClient requireConfidentialClient(HttpServletRequest request, String formClientId, String formClientSecret) {
        ClientCredentials creds = extractCredentials(request, formClientId, formClientSecret);
        return serviceClientService.authenticateConfidentialClient(creds.clientId(), creds.clientSecret());
    }

    /**
     * Authenticates a backend/gateway caller via either confidential ServiceClient credentials
     * (HTTP Basic, X-Client-Id/X-Client-Secret, or form params) OR a scoped X-Api-Key header.
     */
    public void requireServiceCallerWithScope(
            HttpServletRequest request,
            String formClientId,
            String formClientSecret,
            String requiredScope
    ) {
        String apiKeyHeader = request.getHeader("X-Api-Key");
        if (apiKeyHeader != null && !apiKeyHeader.isBlank()) {
            ApiKey apiKey = apiKeyService.authenticateApiKey(apiKeyHeader);
            Set<String> scopes = apiKey.getScopesSet();
            if (requiredScope != null && !scopes.isEmpty() && !scopes.contains(requiredScope)) {
                throw new ForbiddenException("API key lacks required scope: " + requiredScope);
            }
            return;
        }

        ServiceClient client = requireConfidentialClient(request, formClientId, formClientSecret);
        Set<String> allowedScopes = client.getAllowedScopesSet();
        if (requiredScope != null && !allowedScopes.isEmpty() && !allowedScopes.contains(requiredScope)) {
            throw new ForbiddenException("Client lacks required scope: " + requiredScope);
        }
    }
}
