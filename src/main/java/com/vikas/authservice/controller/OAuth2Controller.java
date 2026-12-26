package com.vikas.authservice.controller;

import com.vikas.authservice.dto.ApiResponse;
import com.vikas.authservice.dto.OAuthAuthorizeRequest;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.security.ClientAuthHelper;
import com.vikas.authservice.security.JwtService;
import com.vikas.authservice.service.*;
import com.vikas.authservice.service.oauth.OAuth2GrantHandler;
import com.vikas.authservice.service.oauth.OAuth2TokenService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.LinkedHashMap;
import java.util.Map;

@RestController
@RequestMapping("/oauth2")
@Tag(name = "OAuth 2.0 / OIDC Endpoints", description = "Authorization Code + PKCE (S256), Client Credentials (M2M), Refresh Token, RFC 8693 Token Exchange, Introspection, Revocation, and UserInfo")
public class OAuth2Controller {

    private final UserService userService;
    private final ServiceClientService serviceClientService;
    private final OAuth2TokenService oauth2TokenService;
    private final RefreshTokenService refreshTokenService;
    private final RevokedTokenService revokedTokenService;
    private final TokenIntrospectionService tokenIntrospectionService;
    private final JwtService jwtService;
    private final ClientAuthHelper clientAuthHelper;

    public OAuth2Controller(
            UserService userService,
            ServiceClientService serviceClientService,
            OAuth2TokenService oauth2TokenService,
            RefreshTokenService refreshTokenService,
            RevokedTokenService revokedTokenService,
            TokenIntrospectionService tokenIntrospectionService,
            JwtService jwtService,
            ClientAuthHelper clientAuthHelper
    ) {
        this.userService = userService;
        this.serviceClientService = serviceClientService;
        this.oauth2TokenService = oauth2TokenService;
        this.refreshTokenService = refreshTokenService;
        this.revokedTokenService = revokedTokenService;
        this.tokenIntrospectionService = tokenIntrospectionService;
        this.jwtService = jwtService;
        this.clientAuthHelper = clientAuthHelper;
    }

    @PostMapping("/authorize")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Issue OAuth2 Authorization Code with mandatory PKCE S256")
    public ResponseEntity<ApiResponse<Map<String, Object>>> authorize(
            Authentication authentication,
            @Valid @RequestBody OAuthAuthorizeRequest request,
            HttpServletRequest httpRequest
    ) {
        User user = userService.findByUsername(authentication.getName());
        Map<String, Object> codeResult = serviceClientService.issueAuthorizationCode(
                user,
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Authorization code issued", codeResult));
    }

    @PostMapping(value = "/token", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @Operation(summary = "OAuth 2.0 Token Endpoint (authorization_code, refresh_token, client_credentials, token-exchange)")
    public ResponseEntity<Map<String, Object>> token(
            @RequestParam("grant_type") String grantType,
            @RequestParam(value = "code", required = false) String code,
            @RequestParam(value = "redirect_uri", required = false) String redirectUri,
            @RequestParam(value = "code_verifier", required = false) String codeVerifier,
            @RequestParam(value = "refresh_token", required = false) String refreshToken,
            @RequestParam(value = "scope", required = false) String scope,
            @RequestParam(value = "audience", required = false) String audience,
            @RequestParam(value = "subject_token", required = false) String subjectToken,
            @RequestParam(value = "subject_token_type", required = false) String subjectTokenType,
            @RequestParam(value = "client_id", required = false) String formClientId,
            @RequestParam(value = "client_secret", required = false) String formClientSecret,
            HttpServletRequest httpRequest
    ) {
        var creds = clientAuthHelper.extractCredentials(httpRequest, formClientId, formClientSecret);
        var command = new OAuth2GrantHandler.OAuthTokenCommand(
                creds.clientId(),
                creds.clientSecret(),
                code,
                redirectUri,
                codeVerifier,
                refreshToken,
                scope,
                audience,
                subjectToken,
                subjectTokenType,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(oauth2TokenService.processTokenRequest(grantType, command));
    }

    @PostMapping(value = "/introspect", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE, produces = MediaType.APPLICATION_JSON_VALUE)
    @SecurityRequirement(name = "ClientBasicAuth")
    @Operation(summary = "RFC 7662 OAuth2 Token Introspection")
    public ResponseEntity<Map<String, Object>> introspect(
            @RequestParam("token") String token,
            @RequestParam(value = "token_type_hint", required = false) String tokenTypeHint,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            HttpServletRequest httpRequest
    ) {
        ServiceClient client = clientAuthHelper.requireConfidentialClient(httpRequest, clientId, clientSecret);
        if (!client.getAllowedScopesSet().isEmpty() && !client.getAllowedScopesSet().contains("introspect")) {
            throw new BadRequestException("INSUFFICIENT_CLIENT_SCOPE", "Client is not permitted to call introspect");
        }
        return ResponseEntity.ok(tokenIntrospectionService.introspect(token, tokenTypeHint));
    }

    @PostMapping(value = "/revoke", consumes = MediaType.APPLICATION_FORM_URLENCODED_VALUE)
    @SecurityRequirement(name = "ClientBasicAuth")
    @Operation(summary = "RFC 7009 OAuth2 Token Revocation")
    public ResponseEntity<Void> revoke(
            @RequestParam("token") String token,
            @RequestParam(value = "token_type_hint", required = false) String tokenTypeHint,
            @RequestParam(value = "client_id", required = false) String clientId,
            @RequestParam(value = "client_secret", required = false) String clientSecret,
            HttpServletRequest httpRequest
    ) {
        clientAuthHelper.requireConfidentialClient(httpRequest, clientId, clientSecret);
        if ("refresh_token".equalsIgnoreCase(tokenTypeHint) || !token.contains(".")) {
            refreshTokenService.revokeByRawToken(token, "OAUTH2_REVOKED");
        } else {
            try {
                JwtService.ParsedAccessToken parsed = jwtService.parseAndValidateAccessToken(token);
                revokedTokenService.revokeAccessToken(
                        parsed.jti(),
                        parsed.issuer(),
                        parsed.subject(),
                        parsed.expiresAt(),
                        "OAUTH2_REVOKED"
                );
            } catch (InvalidTokenException ignored) {
                // RFC 7009 recommends returning 200 OK even if the token is already expired or invalid.
            }
        }
        return ResponseEntity.ok().build();
    }

    @GetMapping("/userinfo")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "OIDC UserInfo endpoint")
    public ResponseEntity<Map<String, Object>> userinfo(Authentication authentication) {
        User user = userService.findByUsername(authentication.getName());
        var profile = UserService.toProfileResponse(user);
        Map<String, Object> info = new LinkedHashMap<>();
        info.put("sub", profile.id());
        info.put("preferred_username", profile.username());
        info.put("email", profile.email());
        info.put("email_verified", profile.emailVerified());
        if (profile.fullName() != null) {
            info.put("name", profile.fullName());
        }
        info.put("roles", profile.roles());
        info.put("permissions", profile.permissions());
        return ResponseEntity.ok(info);
    }
}
