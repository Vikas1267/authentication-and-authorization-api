package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.*;
import com.vikas.authservice.entity.Permission;
import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.entity.VerificationToken;
import com.vikas.authservice.exception.AuthExceptions.*;
import com.vikas.authservice.repository.RoleRepository;
import com.vikas.authservice.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicyValidator passwordPolicyValidator;
    private final VerificationTokenService verificationTokenService;
    private final RefreshTokenService refreshTokenService;
    private final NotificationService notificationService;
    private final AuditService auditService;
    private final TokenStateCacheService tokenStateCacheService;
    private final AuthProperties authProperties;

    public UserService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            PasswordEncoder passwordEncoder,
            PasswordPolicyValidator passwordPolicyValidator,
            VerificationTokenService verificationTokenService,
            RefreshTokenService refreshTokenService,
            NotificationService notificationService,
            AuditService auditService,
            TokenStateCacheService tokenStateCacheService,
            AuthProperties authProperties
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordPolicyValidator = passwordPolicyValidator;
        this.verificationTokenService = verificationTokenService;
        this.refreshTokenService = refreshTokenService;
        this.notificationService = notificationService;
        this.auditService = auditService;
        this.tokenStateCacheService = tokenStateCacheService;
        this.authProperties = authProperties;
    }

    @Transactional
    public UserProfileResponse register(RegisterRequest request, String ipAddress, String userAgent) {
        String normalizedUsername = request.getUsername().trim().toLowerCase(Locale.ROOT);
        String normalizedEmail = request.getEmail().trim().toLowerCase(Locale.ROOT);

        passwordPolicyValidator.validate(request.getPassword());

        if (userRepository.existsByUsernameIgnoreCase(normalizedUsername)
                || userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            auditService.log("REGISTER_CONFLICT", normalizedUsername, null, ipAddress, userAgent, false,
                    "Username or email already registered");
            throw new ConflictException("Username or email is already registered");
        }

        Role userRole = roleRepository.findByName("ROLE_USER")
                .orElseThrow(() -> new IllegalStateException("Default role ROLE_USER is not configured"));

        User user = new User(
                normalizedUsername,
                normalizedEmail,
                passwordEncoder.encode(request.getPassword()),
                request.getFullName() != null ? request.getFullName().trim() : null,
                Set.of(userRole)
        );
        user.setPasswordChangedAt(Instant.now());
        User saved = userRepository.save(user);

        String verificationToken = verificationTokenService.createToken(
                saved,
                VerificationToken.TokenType.EMAIL_VERIFICATION,
                authProperties.getSecurity().getVerificationTokenExpirationMinutes()
        );
        notificationService.sendEmailVerification(saved.getEmail(), saved.getUsername(), verificationToken);
        auditService.log("REGISTER", saved.getUsername(), saved.getPublicId(), ipAddress, userAgent, true,
                "User registered successfully");

        return toProfileResponse(saved);
    }

    @Transactional(readOnly = true)
    public User findByUsername(String username) {
        return userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    @Transactional(readOnly = true)
    public User findByPublicId(String publicId) {
        return userRepository.findByPublicId(publicId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
    }

    @Transactional(readOnly = true)
    public UserProfileResponse getProfile(String username) {
        return toProfileResponse(findByUsername(username));
    }

    @Transactional
    public UserProfileResponse updateProfile(String username, UpdateProfileRequest request, String ipAddress, String userAgent) {
        User user = findByUsername(username);
        if (request.getFullName() != null) {
            user.setFullName(request.getFullName().trim());
        }
        if (request.getEmail() != null && !request.getEmail().isBlank()) {
            String newEmail = request.getEmail().trim().toLowerCase(Locale.ROOT);
            if (!newEmail.equalsIgnoreCase(user.getEmail())) {
                if (userRepository.existsByEmailIgnoreCase(newEmail)) {
                    throw new ConflictException("Email is already in use");
                }
                user.setEmail(newEmail);
                user.setEmailVerified(false);
                String verificationToken = verificationTokenService.createToken(
                        user,
                        VerificationToken.TokenType.EMAIL_VERIFICATION,
                        authProperties.getSecurity().getVerificationTokenExpirationMinutes()
                );
                notificationService.sendEmailVerification(newEmail, user.getUsername(), verificationToken);
            }
        }
        User saved = userRepository.save(user);
        auditService.log("PROFILE_UPDATED", saved.getUsername(), saved.getPublicId(), ipAddress, userAgent, true,
                "Profile updated");
        return toProfileResponse(saved);
    }

    @Transactional
    public void changePassword(String username, ChangePasswordRequest request, String ipAddress, String userAgent) {
        User user = findByUsername(username);
        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            auditService.log("PASSWORD_CHANGE_FAILED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, false,
                    "Current password mismatch");
            throw new AuthenticationFailedException("Current password is incorrect");
        }
        if (request.getCurrentPassword().equals(request.getNewPassword())) {
            throw new BadRequestException("PASSWORD_REUSE", "New password must differ from current password");
        }
        passwordPolicyValidator.validate(request.getNewPassword());

        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        user.setPasswordChangedAt(Instant.now());
        user.setTokenVersion(user.getTokenVersion() + 1);
        userRepository.save(user);
        tokenStateCacheService.evictUserState(user.getPublicId());

        refreshTokenService.revokeAllByUser(user, "PASSWORD_CHANGED");
        auditService.log("PASSWORD_CHANGED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Password changed and all active sessions revoked");
    }

    @Transactional
    public void initiatePasswordReset(String email, String ipAddress, String userAgent) {
        if (email == null || email.isBlank()) {
            return;
        }
        String normalizedEmail = email.trim().toLowerCase(Locale.ROOT);
        userRepository.findByEmailIgnoreCase(normalizedEmail).ifPresent(user -> {
            if (user.isEnabled()) {
                String token = verificationTokenService.createToken(
                        user,
                        VerificationToken.TokenType.PASSWORD_RESET,
                        authProperties.getSecurity().getPasswordResetTokenExpirationMinutes()
                );
                notificationService.sendPasswordReset(user.getEmail(), user.getUsername(), token);
                auditService.log("PASSWORD_RESET_REQUESTED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                        "Password reset token issued");
            }
        });
    }

    @Transactional
    public void resetPassword(ResetPasswordRequest request, String ipAddress, String userAgent) {
        passwordPolicyValidator.validate(request.getNewPassword());
        User user = verificationTokenService.consumeToken(
                request.getToken(),
                VerificationToken.TokenType.PASSWORD_RESET
        );
        user.setPassword(passwordEncoder.encode(request.getNewPassword()));
        user.setPasswordChangedAt(Instant.now());
        user.setTokenVersion(user.getTokenVersion() + 1);
        user.setFailedLoginAttempts(0);
        user.setAccountLocked(false);
        user.setLockedUntil(null);
        userRepository.save(user);
        tokenStateCacheService.evictUserState(user.getPublicId());

        refreshTokenService.revokeAllByUser(user, "PASSWORD_RESET");
        auditService.log("PASSWORD_RESET_COMPLETED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Password reset and all sessions revoked");
    }

    @Transactional
    public void verifyEmail(String rawToken, String ipAddress, String userAgent) {
        User user = verificationTokenService.consumeToken(
                rawToken,
                VerificationToken.TokenType.EMAIL_VERIFICATION
        );
        user.setEmailVerified(true);
        userRepository.save(user);
        auditService.log("EMAIL_VERIFIED", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Email verified");
    }

    @Transactional
    public void resendEmailVerification(String username, String ipAddress, String userAgent) {
        User user = findByUsername(username);
        if (user.isEmailVerified()) {
            return;
        }
        String token = verificationTokenService.createToken(
                user,
                VerificationToken.TokenType.EMAIL_VERIFICATION,
                authProperties.getSecurity().getVerificationTokenExpirationMinutes()
        );
        notificationService.sendEmailVerification(user.getEmail(), user.getUsername(), token);
        auditService.log("EMAIL_VERIFICATION_RESENT", user.getUsername(), user.getPublicId(), ipAddress, userAgent, true,
                "Verification token re-issued");
    }

    @Transactional
    public void deactivateAccount(String username, String currentPassword, String ipAddress, String userAgent) {
        User user = findByUsername(username);
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            auditService.log("ACCOUNT_DEACTIVATE_FAILED", user.getUsername(), user.getPublicId(),
                    ipAddress, userAgent, false, "Current password mismatch");
            throw new AuthenticationFailedException("Current password is incorrect");
        }
        user.setEnabled(false);
        user.setTokenVersion(user.getTokenVersion() + 1);
        user.setMfaEnabled(false);
        user.setMfaSecretEncrypted(null);
        user.setMfaPendingSecretEncrypted(null);
        userRepository.save(user);
        tokenStateCacheService.evictUserState(user.getPublicId());
        refreshTokenService.revokeAllByUser(user, "ACCOUNT_DEACTIVATED");
        auditService.log("ACCOUNT_DEACTIVATED", user.getUsername(), user.getPublicId(),
                ipAddress, userAgent, true, "User self-deactivated account");
    }

    public static UserProfileResponse toProfileResponse(User user) {
        List<String> roles = user.getRoles().stream()
                .map(Role::getName)
                .distinct()
                .sorted()
                .toList();
        List<String> permissions = user.getRoles().stream()
                .flatMap(r -> r.getPermissions().stream())
                .map(Permission::getName)
                .distinct()
                .sorted()
                .toList();
        return new UserProfileResponse(
                user.getPublicId(),
                user.getUsername(),
                user.getEmail(),
                user.getFullName(),
                user.isEmailVerified(),
                user.isEnabled(),
                user.isCurrentlyLocked(),
                user.isMfaEnabled(),
                roles,
                permissions,
                user.getLastLoginAt(),
                user.getCreatedAt()
        );
    }
}
