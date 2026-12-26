package com.vikas.authservice.service;

import com.vikas.authservice.dto.AuthorizeCheckRequest;
import com.vikas.authservice.dto.AuthorizeCheckResponse;
import com.vikas.authservice.entity.RefreshToken;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.repository.RefreshTokenRepository;
import com.vikas.authservice.repository.UserRepository;
import com.vikas.authservice.security.JwtService;
import org.springframework.security.access.hierarchicalroles.RoleHierarchy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

@Service
public class TokenIntrospectionService {

    private final JwtService jwtService;
    private final RevokedTokenService revokedTokenService;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RoleHierarchy roleHierarchy;
    private final TokenStateCacheService cacheService;

    public TokenIntrospectionService(
            JwtService jwtService,
            RevokedTokenService revokedTokenService,
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            RoleHierarchy roleHierarchy,
            TokenStateCacheService cacheService
    ) {
        this.jwtService = jwtService;
        this.revokedTokenService = revokedTokenService;
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.roleHierarchy = roleHierarchy;
        this.cacheService = cacheService;
    }

    @Transactional(readOnly = true)
    public Map<String, Object> introspect(String token, String tokenTypeHint) {
        if (token == null || token.isBlank()) {
            return Map.of("active", false);
        }

        if ("refresh_token".equalsIgnoreCase(tokenTypeHint)) {
            return introspectRefreshToken(token);
        }

        try {
            JwtService.ParsedAccessToken parsed = validateLiveAccessToken(token);
            Map<String, Object> body = new LinkedHashMap<>();
            body.put("active", true);
            body.put("scope", String.join(" ", parsed.scopes()));
            if (parsed.clientId() != null) {
                body.put("client_id", parsed.clientId());
            }
            if (parsed.username() != null) {
                body.put("username", parsed.username());
            }
            if (parsed.email() != null) {
                body.put("email", parsed.email());
            }
            body.put("token_type", "Bearer");
            body.put("subject_type", parsed.subjectType());
            body.put("exp", parsed.expiresAt().getEpochSecond());
            body.put("iat", parsed.issuedAt().getEpochSecond());
            body.put("sub", parsed.subject());
            body.put("aud", parsed.audiences());
            body.put("iss", parsed.issuer());
            body.put("jti", parsed.jti());
            body.put("roles", parsed.roles());
            body.put("permissions", parsed.permissions());
            return body;
        } catch (InvalidTokenException ex) {
            // If no hint was passed and token isn't a JWT, optionally check opaque refresh token
            if (tokenTypeHint == null && !token.contains(".")) {
                return introspectRefreshToken(token);
            }
            return Map.of("active", false);
        }
    }

    @Transactional(readOnly = true)
    public AuthorizeCheckResponse authorizeCheck(AuthorizeCheckRequest req) {
        if (req.getToken() == null || req.getToken().isBlank()) {
            return new AuthorizeCheckResponse(false, false, "Missing access token",
                    null, null, null, null, null, null, null, null, null, null);
        }

        JwtService.ParsedAccessToken parsed;
        try {
            parsed = validateLiveAccessToken(req.getToken());
        } catch (InvalidTokenException ex) {
            return new AuthorizeCheckResponse(false, false, ex.getMessage(),
                    null, null, null, null, null, null, null, null, null, null);
        }

        // Check audience if requested by calling backend
        if (req.getAudience() != null && !req.getAudience().isBlank()) {
            if (!parsed.audiences().contains(req.getAudience().trim())) {
                return deny(parsed, "Token audience mismatch");
            }
        }

        // Check required roles (respecting RoleHierarchy so ROLE_ADMIN satisfies ROLE_USER checks)
        if (req.getRequiredRoles() != null && !req.getRequiredRoles().isEmpty()) {
            var directAuthorities = parsed.roles().stream()
                    .map(SimpleGrantedAuthority::new)
                    .toList();
            Set<String> effectiveRoles = roleHierarchy.getReachableGrantedAuthorities(directAuthorities)
                    .stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(java.util.stream.Collectors.toSet());
            boolean rolesOk = req.isRequireAllRoles()
                    ? effectiveRoles.containsAll(req.getRequiredRoles())
                    : req.getRequiredRoles().stream().anyMatch(effectiveRoles::contains);
            if (!rolesOk) {
                return deny(parsed, "Insufficient roles");
            }
        }

        // Check required permissions
        if (req.getRequiredPermissions() != null && !req.getRequiredPermissions().isEmpty()) {
            Set<String> userPerms = new HashSet<>(parsed.permissions());
            boolean permsOk = req.isRequireAllPermissions()
                    ? userPerms.containsAll(req.getRequiredPermissions())
                    : req.getRequiredPermissions().stream().anyMatch(userPerms::contains);
            if (!permsOk) {
                return deny(parsed, "Insufficient permissions");
            }
        }

        // Check required OAuth scopes
        if (req.getRequiredScopes() != null && !req.getRequiredScopes().isEmpty()) {
            Set<String> tokenScopes = new HashSet<>(parsed.scopes());
            if (!tokenScopes.containsAll(req.getRequiredScopes())) {
                return deny(parsed, "Insufficient scopes");
            }
        }

        return new AuthorizeCheckResponse(
                true,
                true,
                "Authorized",
                parsed.subject(),
                parsed.subjectType(),
                parsed.username(),
                parsed.email(),
                parsed.clientId(),
                parsed.roles(),
                parsed.permissions(),
                parsed.scopes(),
                parsed.audiences(),
                parsed.expiresAt()
        );
    }

    public JwtService.ParsedAccessToken validateLiveAccessToken(String rawToken) {
        JwtService.ParsedAccessToken parsed = jwtService.parseAndValidateAccessToken(rawToken);
        if (revokedTokenService.isRevoked(parsed.jti(), parsed.issuer())) {
            throw new InvalidTokenException("Access token has been revoked");
        }
        if ("user".equals(parsed.subjectType())) {
            TokenStateCacheService.UserAuthState state = cacheService.getCachedUserState(parsed.subject())
                    .orElseGet(() -> {
                        TokenStateCacheService.UserAuthState loaded = userRepository.findAuthStateByPublicId(parsed.subject())
                                .orElseThrow(() -> new InvalidTokenException("Token subject no longer exists"));
                        cacheService.cacheUserState(loaded);
                        return loaded;
                    });
            if (!state.enabled()) {
                throw new InvalidTokenException("User account is disabled");
            }
            if (state.isCurrentlyLocked()) {
                throw new InvalidTokenException("User account is locked");
            }
            if (parsed.tokenVersion() != state.tokenVersion()) {
                throw new InvalidTokenException("Access token has been invalidated");
            }
        }
        return parsed;
    }

    private Map<String, Object> introspectRefreshToken(String rawToken) {
        String hash = TokenHashUtil.sha256Hex(rawToken);
        Optional<RefreshToken> found = refreshTokenRepository.findByTokenHash(hash);
        if (found.isEmpty()) {
            return Map.of("active", false);
        }
        RefreshToken rt = found.get();
        User user = rt.getUser();
        if (rt.isRevoked() || rt.getExpiryDate().isBefore(Instant.now()) || !user.isEnabled() || user.isCurrentlyLocked()) {
            return Map.of("active", false);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("active", true);
        body.put("token_type", "refresh_token");
        body.put("sub", user.getPublicId());
        body.put("username", user.getUsername());
        if (rt.getClientId() != null) {
            body.put("client_id", rt.getClientId());
        }
        body.put("exp", rt.getExpiryDate().getEpochSecond());
        body.put("iat", rt.getCreatedAt().getEpochSecond());
        return body;
    }

    private AuthorizeCheckResponse deny(JwtService.ParsedAccessToken parsed, String reason) {
        return new AuthorizeCheckResponse(
                true,
                false,
                reason,
                parsed.subject(),
                parsed.subjectType(),
                parsed.username(),
                parsed.email(),
                parsed.clientId(),
                parsed.roles(),
                parsed.permissions(),
                parsed.scopes(),
                parsed.audiences(),
                parsed.expiresAt()
        );
    }
}
