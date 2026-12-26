package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.OAuthAuthorizeRequest;
import com.vikas.authservice.entity.AuthorizationCode;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.*;
import com.vikas.authservice.repository.AuthorizationCodeRepository;
import com.vikas.authservice.repository.ServiceClientRepository;
import com.vikas.authservice.repository.UserRepository;
import com.vikas.authservice.security.JwtService;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;

@Service
public class ServiceClientService {

    private final ServiceClientRepository clientRepository;
    private final AuthorizationCodeRepository codeRepository;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final AuditService auditService;
    private final AuthProperties authProperties;

    public ServiceClientService(
            ServiceClientRepository clientRepository,
            AuthorizationCodeRepository codeRepository,
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            AuditService auditService,
            AuthProperties authProperties
    ) {
        this.clientRepository = clientRepository;
        this.codeRepository = codeRepository;
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.auditService = auditService;
        this.authProperties = authProperties;
    }

    @Transactional(readOnly = true)
    public ServiceClient authenticateConfidentialClient(String clientId, String clientSecret) {
        if (clientId == null || clientId.isBlank() || clientSecret == null || clientSecret.isBlank()) {
            throw new InvalidClientException("Client credentials are required");
        }
        ServiceClient client = clientRepository.findByClientId(clientId.trim())
                .filter(ServiceClient::isEnabled)
                .orElseThrow(() -> new InvalidClientException("Invalid client credentials"));

        if (client.getClientType() != ServiceClient.ClientType.CONFIDENTIAL
                || client.getClientSecretHash() == null
                || !passwordEncoder.matches(clientSecret, client.getClientSecretHash())) {
            throw new InvalidClientException("Invalid client credentials");
        }
        return client;
    }

    @Transactional
    public Map<String, Object> issueAuthorizationCode(User user, OAuthAuthorizeRequest request, String ip, String ua) {
        ServiceClient client = clientRepository.findByClientId(request.getClientId().trim())
                .filter(ServiceClient::isEnabled)
                .orElseThrow(() -> new InvalidClientException("Unknown or disabled client_id"));

        if (!client.getGrantTypesSet().contains("authorization_code")) {
            throw new BadRequestException("UNAUTHORIZED_CLIENT", "Client is not authorized for authorization_code grant");
        }

        // Exact redirect_uri matching prevents open-redirect token leaks.
        if (!client.getRedirectUrisSet().contains(request.getRedirectUri())) {
            throw new BadRequestException("INVALID_REDIRECT_URI", "redirect_uri does not match registered exact allowlist");
        }

        if (!"S256".equals(request.getCodeChallengeMethod())) {
            throw new BadRequestException("INVALID_PKCE", "Only S256 PKCE code_challenge_method is permitted");
        }
        String challenge = request.getCodeChallenge().trim();
        if (challenge.length() < 43 || challenge.length() > 128) {
            throw new BadRequestException("INVALID_PKCE", "Invalid PKCE code_challenge length");
        }

        Set<String> grantedScopes = resolveScopes(client, request.getScope());
        String resolvedAudience = resolveAudience(client, request.getAudience());

        String rawCode = TokenHashUtil.generateOpaqueToken(32);
        AuthorizationCode authCode = new AuthorizationCode();
        authCode.setCodeHash(TokenHashUtil.sha256Hex(rawCode));
        authCode.setClientId(client.getClientId());
        authCode.setUserPublicId(user.getPublicId());
        authCode.setRedirectUri(request.getRedirectUri());
        authCode.setScope(String.join(" ", grantedScopes));
        authCode.setAudience(resolvedAudience);
        authCode.setCodeChallenge(challenge);
        authCode.setCodeChallengeMethod("S256");
        authCode.setNonce(request.getNonce());
        authCode.setExpiresAt(Instant.now().plusSeconds(authProperties.getJwt().getAuthCodeExpirationSeconds()));
        codeRepository.save(authCode);

        auditService.log("OAUTH_AUTHORIZE_CODE_ISSUED", user.getUsername(), user.getPublicId(), ip, ua, true,
                "client_id=" + client.getClientId());

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("code", rawCode);
        result.put("redirect_uri", request.getRedirectUri());
        if (request.getState() != null) {
            result.put("state", request.getState());
        }
        result.put("expires_in", authProperties.getJwt().getAuthCodeExpirationSeconds());
        return result;
    }

    @Transactional(noRollbackFor = {InvalidTokenException.class, BadRequestException.class, InvalidClientException.class})
    public Map<String, Object> exchangeAuthorizationCode(
            String clientId,
            String clientSecret,
            String rawCode,
            String redirectUri,
            String codeVerifier,
            String ip,
            String ua
    ) {
        if (clientId == null || rawCode == null || redirectUri == null || codeVerifier == null) {
            throw new BadRequestException("INVALID_REQUEST", "client_id, code, redirect_uri, and code_verifier are required");
        }

        ServiceClient client = clientRepository.findByClientId(clientId.trim())
                .filter(ServiceClient::isEnabled)
                .orElseThrow(() -> new InvalidClientException("Unknown or disabled client_id"));

        if (!client.getGrantTypesSet().contains("authorization_code")) {
            throw new BadRequestException("UNAUTHORIZED_CLIENT", "Client is not permitted for authorization_code grant");
        }

        if (client.getClientType() == ServiceClient.ClientType.CONFIDENTIAL) {
            authenticateConfidentialClient(clientId, clientSecret);
        }

        AuthorizationCode authCode = codeRepository.findByCodeHash(TokenHashUtil.sha256Hex(rawCode))
                .orElseThrow(() -> new InvalidTokenException("Invalid authorization code"));

        // Authorization codes are single-use; replay revokes any refresh family issued from this code.
        if (authCode.isUsed()) {
            if (authCode.getIssuedRefreshFamilyId() != null) {
                refreshTokenService.revokeFamily(authCode.getIssuedRefreshFamilyId(), "AUTH_CODE_REPLAY");
            }
            auditService.log("OAUTH_CODE_REPLAY_DETECTED", null, authCode.getUserPublicId(), ip, ua, false,
                    "Replayed authorization code for client_id=" + clientId);
            throw new InvalidTokenException("Authorization code has already been used");
        }

        if (authCode.getExpiresAt().isBefore(Instant.now())) {
            authCode.setUsed(true);
            codeRepository.save(authCode);
            throw new InvalidTokenException("Authorization code has expired");
        }

        if (!authCode.getClientId().equals(client.getClientId()) || !authCode.getRedirectUri().equals(redirectUri)) {
            throw new BadRequestException("INVALID_GRANT", "client_id or redirect_uri mismatch");
        }

        // Verify PKCE S256 in constant time
        String computedChallenge = TokenHashUtil.pkceS256Challenge(codeVerifier);
        if (!MessageDigest.isEqual(
                computedChallenge.getBytes(StandardCharsets.US_ASCII),
                authCode.getCodeChallenge().getBytes(StandardCharsets.US_ASCII))) {
            auditService.log("OAUTH_PKCE_FAILED", null, authCode.getUserPublicId(), ip, ua, false,
                    "PKCE verification failed for client_id=" + clientId);
            throw new InvalidTokenException("PKCE code_verifier verification failed");
        }

        User user = userRepository.findByPublicId(authCode.getUserPublicId())
                .orElseThrow(() -> new InvalidTokenException("Associated user no longer exists"));
        if (!user.isEnabled()) {
            throw new AccountDisabledException("Account is disabled");
        }
        if (user.isCurrentlyLocked()) {
            throw new AccountLockedException("Account is temporarily locked");
        }

        List<String> scopes = authCode.getScope() == null || authCode.getScope().isBlank()
                ? List.of()
                : Arrays.stream(authCode.getScope().split("\\s+")).toList();

        String accessToken = jwtService.generateUserAccessToken(user, client.getClientId(), scopes, authCode.getAudience());

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", accessToken);
        response.put("token_type", "Bearer");
        response.put("expires_in", authProperties.getJwt().getAccessTokenExpirationSeconds());
        response.put("scope", String.join(" ", scopes));

        if (client.getGrantTypesSet().contains("refresh_token")) {
            var refresh = refreshTokenService.createRefreshToken(user, client.getClientId(), ip, ua);
            authCode.setIssuedRefreshFamilyId(refresh.entity().getFamilyId());
            response.put("refresh_token", refresh.rawToken());
        }

        if (scopes.contains("openid")) {
            response.put("id_token", jwtService.generateIdToken(user, client.getClientId(), authCode.getNonce()));
        }

        authCode.setUsed(true);
        codeRepository.save(authCode);

        auditService.log("OAUTH_TOKEN_ISSUED", user.getUsername(), user.getPublicId(), ip, ua, true,
                "grant_type=authorization_code client_id=" + client.getClientId());
        return response;
    }

    @Transactional
    public Map<String, Object> issueClientCredentialsToken(
            String clientId,
            String clientSecret,
            String requestedScope,
            String requestedAudience,
            String ip,
            String ua
    ) {
        ServiceClient client = authenticateConfidentialClient(clientId, clientSecret);
        if (!client.getGrantTypesSet().contains("client_credentials")) {
            throw new BadRequestException("UNAUTHORIZED_CLIENT", "Client is not permitted for client_credentials grant");
        }

        Set<String> grantedScopes = resolveScopes(client, requestedScope);
        String resolvedAudience = resolveAudience(client, requestedAudience);
        String accessToken = jwtService.generateClientAccessToken(client, grantedScopes, resolvedAudience);

        auditService.log("CLIENT_TOKEN_ISSUED", client.getClientId(), "client:" + client.getClientId(), ip, ua, true,
                "grant_type=client_credentials scopes=" + String.join(" ", grantedScopes));

        // Per OAuth 2.0 best practices, client_credentials grants do not issue refresh tokens.
        Map<String, Object> response = new LinkedHashMap<>();
        response.put("access_token", accessToken);
        response.put("token_type", "Bearer");
        response.put("expires_in", authProperties.getJwt().getAccessTokenExpirationSeconds());
        response.put("scope", String.join(" ", grantedScopes));
        return response;
    }

    @Scheduled(fixedDelay = 600_000)
    @Transactional
    public void purgeExpiredCodes() {
        codeRepository.deleteExpiredBefore(Instant.now());
    }

    private Set<String> resolveScopes(ServiceClient client, String requestedScope) {
        Set<String> allowed = client.getAllowedScopesSet();
        if (requestedScope == null || requestedScope.isBlank()) {
            return allowed;
        }
        Set<String> requested = new LinkedHashSet<>(Arrays.stream(requestedScope.trim().split("\\s+")).toList());
        if (!allowed.isEmpty() && !allowed.containsAll(requested)) {
            throw new BadRequestException("INVALID_SCOPE", "Requested scope exceeds client allowed scopes");
        }
        return requested;
    }

    private String resolveAudience(ServiceClient client, String requestedAudience) {
        Set<String> allowed = client.getAllowedAudiencesSet();
        if (requestedAudience != null && !requestedAudience.isBlank()) {
            String trimmed = requestedAudience.trim();
            if (!allowed.isEmpty() && !allowed.contains(trimmed)) {
                throw new BadRequestException("INVALID_AUDIENCE", "Requested audience exceeds client allowed audiences");
            }
            return trimmed;
        }
        return allowed.isEmpty() ? authProperties.getJwt().getDefaultAudience() : allowed.iterator().next();
    }
}
