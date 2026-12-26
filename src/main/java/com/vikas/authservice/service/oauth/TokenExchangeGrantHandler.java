package com.vikas.authservice.service.oauth;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import com.vikas.authservice.security.JwtService;
import com.vikas.authservice.service.AuditService;
import com.vikas.authservice.service.ServiceClientService;
import com.vikas.authservice.service.TokenIntrospectionService;
import org.springframework.stereotype.Component;

import java.util.*;

/**
 * RFC 8693 OAuth 2.0 Token Exchange handler for secure backend-to-backend identity propagation:
 * exchanges an incoming user access token for a downscoped, target-audience JWT carrying an `act` actor claim.
 */
@Component
public class TokenExchangeGrantHandler implements OAuth2GrantHandler {

    public static final String GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
    public static final String ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token";

    private final ServiceClientService serviceClientService;
    private final TokenIntrospectionService tokenIntrospectionService;
    private final JwtService jwtService;
    private final AuditService auditService;
    private final AuthProperties authProperties;

    public TokenExchangeGrantHandler(
            ServiceClientService serviceClientService,
            TokenIntrospectionService tokenIntrospectionService,
            JwtService jwtService,
            AuditService auditService,
            AuthProperties authProperties
    ) {
        this.serviceClientService = serviceClientService;
        this.tokenIntrospectionService = tokenIntrospectionService;
        this.jwtService = jwtService;
        this.auditService = auditService;
        this.authProperties = authProperties;
    }

    @Override
    public String grantType() {
        return GRANT_TYPE;
    }

    @Override
    public Map<String, Object> handle(OAuthTokenCommand cmd) {
        ServiceClient callingClient = serviceClientService.authenticateConfidentialClient(
                cmd.clientId(), cmd.clientSecret());
        if (!callingClient.getGrantTypesSet().contains(GRANT_TYPE)
                && !callingClient.getGrantTypesSet().contains("token_exchange")) {
            throw new BadRequestException("UNAUTHORIZED_CLIENT",
                    "Client is not authorized for RFC 8693 token-exchange grant");
        }

        if (cmd.subjectToken() == null || cmd.subjectToken().isBlank()) {
            throw new BadRequestException("INVALID_REQUEST", "subject_token is required");
        }
        if (cmd.subjectTokenType() != null && !cmd.subjectTokenType().isBlank()
                && !ACCESS_TOKEN_TYPE.equals(cmd.subjectTokenType())) {
            throw new BadRequestException("INVALID_REQUEST", "Unsupported subject_token_type");
        }

        JwtService.ParsedAccessToken original = tokenIntrospectionService.validateLiveAccessToken(cmd.subjectToken());

        // Downscope strictly: cannot escalate beyond original token scopes OR client allowed scopes
        Set<String> originalScopes = new LinkedHashSet<>(original.scopes());
        Set<String> clientAllowedScopes = callingClient.getAllowedScopesSet();
        Set<String> requestedScopes = (cmd.scope() != null && !cmd.scope().isBlank())
                ? new LinkedHashSet<>(Arrays.stream(cmd.scope().trim().split("\\s+")).toList())
                : new LinkedHashSet<>(originalScopes);

        if (!originalScopes.containsAll(requestedScopes)) {
            throw new BadRequestException("INVALID_SCOPE", "Cannot escalate scope beyond subject_token scopes");
        }
        if (!clientAllowedScopes.isEmpty() && !clientAllowedScopes.containsAll(requestedScopes)) {
            throw new BadRequestException("INVALID_SCOPE", "Requested scope exceeds calling client allowed scopes");
        }

        String targetAudience = (cmd.audience() != null && !cmd.audience().isBlank())
                ? cmd.audience().trim()
                : authProperties.getJwt().getDefaultAudience();

        Set<String> allowedAuds = callingClient.getAllowedAudiencesSet();
        if (!allowedAuds.isEmpty() && !allowedAuds.contains(targetAudience)) {
            throw new BadRequestException("INVALID_AUDIENCE", "Target audience is not permitted for client");
        }

        String delegatedJwt = jwtService.generateDelegatedTokenFromParsed(
                original, callingClient.getClientId(), requestedScopes, targetAudience);

        auditService.log("OAUTH_TOKEN_EXCHANGED", original.username(), original.subject(),
                cmd.ipAddress(), cmd.userAgent(), true,
                "actor=client:" + callingClient.getClientId() + " target_aud=" + targetAudience);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", delegatedJwt);
        response.put("issued_token_type", ACCESS_TOKEN_TYPE);
        response.put("token_type", "Bearer");
        response.put("expires_in", authProperties.getJwt().getAccessTokenExpirationSeconds());
        response.put("scope", String.join(" ", requestedScopes));
        return response;
    }
}
