package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.LoginRequest;
import com.vikas.authservice.dto.LoginResponse;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.*;
import com.vikas.authservice.repository.ServiceClientRepository;
import com.vikas.authservice.repository.UserRepository;
import com.vikas.authservice.security.JwtService;
import jakarta.annotation.PostConstruct;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final ServiceClientRepository serviceClientRepository;
    private final AuthenticationManager authenticationManager;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final RevokedTokenService revokedTokenService;
    private final TokenStateCacheService tokenStateCacheService;
    private final AuditService auditService;
    private final AuthProperties authProperties;

    private String dummyBcryptHash;

    public AuthService(
            UserRepository userRepository,
            ServiceClientRepository serviceClientRepository,
            AuthenticationManager authenticationManager,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            RevokedTokenService revokedTokenService,
            TokenStateCacheService tokenStateCacheService,
            AuditService auditService,
            AuthProperties authProperties
    ) {
        this.userRepository = userRepository;
        this.serviceClientRepository = serviceClientRepository;
        this.authenticationManager = authenticationManager;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.revokedTokenService = revokedTokenService;
        this.tokenStateCacheService = tokenStateCacheService;
        this.auditService = auditService;
        this.authProperties = authProperties;
    }

    @PostConstruct
    void initDummyHash() {
        // Precompute dummy hash once so missing-user login checks execute constant-work BCrypt verification.
        this.dummyBcryptHash = passwordEncoder.encode("constant-time-dummy-password-guard");
    }

    @Transactional(noRollbackFor = {
            AuthenticationFailedException.class,
            AccountLockedException.class,
            AccountDisabledException.class,
            EmailNotVerifiedException.class
    })
    public LoginResponse login(LoginRequest request, String ipAddress, String userAgent) {
        String identifier = request.getUsernameOrEmail().trim();
        User user = userRepository.findByUsernameIgnoreCaseOrEmailIgnoreCase(identifier, identifier)
                .orElse(null);

        if (user == null) {
            passwordEncoder.matches(request.getPassword(), dummyBcryptHash);
            auditService.log("LOGIN_FAILURE", identifier, null, ipAddress, userAgent, false,
                    "Unknown username or email");
            throw new AuthenticationFailedException("Invalid username or password");
        }

        if (!user.isEnabled()) {
            auditService.log("LOGIN_FAILURE", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Account disabled");
            throw new AccountDisabledException("Account is disabled");
        }

        Instant now = Instant.now();
        if (user.isCurrentlyLocked()) {
            auditService.log("LOGIN_FAILURE", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Attempted login while account locked");
            throw new AccountLockedException("Account is temporarily locked. Try again later.");
        }

        // Clear expired temporary lock before attempting authentication
        if (user.isAccountLocked() && user.getLockedUntil() != null && user.getLockedUntil().isBefore(now)) {
            user.setAccountLocked(false);
            user.setLockedUntil(null);
            user.setFailedLoginAttempts(0);
        }

        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(user.getUsername(), request.getPassword())
            );
        } catch (BadCredentialsException ex) {
            handleFailedAttempt(user, now, ipAddress, userAgent);
            throw new AuthenticationFailedException("Invalid username or password");
        } catch (AuthenticationException ex) {
            auditService.log("LOGIN_FAILURE", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Authentication rejected");
            throw new AuthenticationFailedException("Invalid username or password");
        }

        if (authProperties.getSecurity().isRequireEmailVerification() && !user.isEmailVerified()) {
            auditService.log("LOGIN_FAILURE", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Email not verified");
            throw new EmailNotVerifiedException("Please verify your email address before logging in");
        }

        String clientId = validateOptionalClientAndAudience(request.getClientId(), request.getAudience());

        user.setFailedLoginAttempts(0);
        user.setAccountLocked(false);
        user.setLockedUntil(null);

        if (user.isMfaEnabled()) {
            User savedUser = userRepository.save(user);
            String mfaToken = jwtService.generateMfaChallengeToken(savedUser, clientId, request.getAudience());
            auditService.log("MFA_CHALLENGE_ISSUED", savedUser.getUsername(), savedUser.getPublicId(),
                    ipAddress, userAgent, true, "Password verified; awaiting TOTP MFA challenge");
            return LoginResponse.mfaChallenge(mfaToken);
        }

        user.setLastLoginAt(now);
        User savedUser = userRepository.save(user);

        String accessToken = jwtService.generateUserAccessToken(savedUser, clientId, null, request.getAudience());
        var refresh = refreshTokenService.createRefreshToken(savedUser, clientId, ipAddress, userAgent);

        auditService.log("LOGIN_SUCCESS", savedUser.getUsername(), savedUser.getPublicId(), ipAddress, userAgent, true,
                "Login succeeded, session=" + refresh.entity().getFamilyId());

        return new LoginResponse(
                accessToken,
                refresh.rawToken(),
                authProperties.getJwt().getAccessTokenExpirationSeconds(),
                authProperties.getJwt().getRefreshTokenExpirationSeconds(),
                refresh.entity().getFamilyId(),
                UserService.toProfileResponse(savedUser)
        );
    }

    @Transactional(noRollbackFor = {
            TokenReuseDetectedException.class,
            InvalidTokenException.class,
            AccountDisabledException.class,
            AccountLockedException.class
    })
    public LoginResponse refresh(String rawRefreshToken, String audience, String ipAddress, String userAgent) {
        var rotated = refreshTokenService.rotateRefreshToken(rawRefreshToken, ipAddress, userAgent);
        User user = rotated.entity().getUser();
        String clientId = rotated.entity().getClientId();
        if (audience != null && !audience.isBlank() && clientId != null) {
            validateOptionalClientAndAudience(clientId, audience);
        }

        String newAccessToken = jwtService.generateUserAccessToken(user, clientId, null, audience);
        auditService.log("TOKEN_REFRESH", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Rotated refresh token in family=" + rotated.entity().getFamilyId());

        return new LoginResponse(
                newAccessToken,
                rotated.rawToken(),
                authProperties.getJwt().getAccessTokenExpirationSeconds(),
                authProperties.getJwt().getRefreshTokenExpirationSeconds(),
                rotated.entity().getFamilyId(),
                UserService.toProfileResponse(user)
        );
    }

    @Transactional
    public void logout(String username, String accessToken, String rawRefreshToken, String ipAddress, String userAgent) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (accessToken != null && !accessToken.isBlank()) {
            try {
                JwtService.ParsedAccessToken parsed = jwtService.parseAndValidateAccessToken(accessToken);
                revokedTokenService.revokeAccessToken(
                        parsed.jti(),
                        parsed.issuer(),
                        parsed.subject(),
                        parsed.expiresAt(),
                        "LOGOUT"
                );
            } catch (InvalidTokenException ignored) {
                // Already invalid or expired
            }
        }

        if (rawRefreshToken != null && !rawRefreshToken.isBlank()) {
            refreshTokenService.revokeByRawToken(rawRefreshToken, "LOGOUT");
        } else {
            refreshTokenService.revokeAllByUser(user, "LOGOUT");
        }

        auditService.log("LOGOUT", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "User logged out");
    }

    @Transactional
    public void logoutAll(String username, String accessToken, String ipAddress, String userAgent) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        user.setTokenVersion(user.getTokenVersion() + 1);
        userRepository.save(user);
        tokenStateCacheService.evictUserState(user.getPublicId());
        refreshTokenService.revokeAllByUser(user, "LOGOUT_ALL");

        if (accessToken != null && !accessToken.isBlank()) {
            try {
                JwtService.ParsedAccessToken parsed = jwtService.parseAndValidateAccessToken(accessToken);
                revokedTokenService.revokeAccessToken(
                        parsed.jti(),
                        parsed.issuer(),
                        parsed.subject(),
                        parsed.expiresAt(),
                        "LOGOUT_ALL"
                );
            } catch (InvalidTokenException ignored) {
                // Token version bump also invalidates it immediately
            }
        }

        auditService.log("LOGOUT_ALL", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Revoked all sessions and invalidated existing access tokens");
    }

    private void handleFailedAttempt(User user, Instant now, String ipAddress, String userAgent) {
        int attempts = user.getFailedLoginAttempts() + 1;
        user.setFailedLoginAttempts(attempts);
        int maxAttempts = authProperties.getSecurity().getMaxFailedAttempts();

        if (attempts >= maxAttempts) {
            user.setAccountLocked(true);
            user.setLockedUntil(now.plusSeconds(authProperties.getSecurity().getLockDurationMinutes() * 60));
            userRepository.save(user);
            tokenStateCacheService.evictUserState(user.getPublicId());
            auditService.log("ACCOUNT_LOCKED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Locked after " + attempts + " failed login attempts");
            throw new AccountLockedException("Account temporarily locked due to too many failed login attempts");
        }

        userRepository.save(user);
        auditService.log("LOGIN_FAILURE", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                "Invalid password (attempt " + attempts + " of " + maxAttempts + ")");
    }

    private String validateOptionalClientAndAudience(String clientId, String requestedAudience) {
        if (clientId == null || clientId.isBlank()) {
            return null;
        }
        ServiceClient client = serviceClientRepository.findByClientId(clientId.trim())
                .filter(ServiceClient::isEnabled)
                .orElseThrow(() -> new InvalidClientException("Unknown or disabled client_id"));

        if (requestedAudience != null && !requestedAudience.isBlank()) {
            Set<String> allowedAudiences = client.getAllowedAudiencesSet();
            if (!allowedAudiences.isEmpty() && !allowedAudiences.contains(requestedAudience.trim())) {
                throw new BadRequestException("INVALID_AUDIENCE", "Requested audience is not permitted for client");
            }
        }
        return client.getClientId();
    }
}
