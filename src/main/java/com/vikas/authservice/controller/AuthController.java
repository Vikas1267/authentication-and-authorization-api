package com.vikas.authservice.controller;

import com.vikas.authservice.dto.*;
import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.security.CookieUtil;
import com.vikas.authservice.service.AuditService;
import com.vikas.authservice.service.AuthService;
import com.vikas.authservice.service.RefreshTokenService;
import com.vikas.authservice.service.UserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/auth")
@Tag(name = "Authentication & Sessions", description = "Core registration, login, refresh rotation, logout, and active session management")
public class AuthController {

    private final UserService userService;
    private final AuthService authService;
    private final RefreshTokenService refreshTokenService;
    private final CookieUtil cookieUtil;

    public AuthController(
            UserService userService,
            AuthService authService,
            RefreshTokenService refreshTokenService,
            CookieUtil cookieUtil
    ) {
        this.userService = userService;
        this.authService = authService;
        this.refreshTokenService = refreshTokenService;
        this.cookieUtil = cookieUtil;
    }

    @PostMapping("/register")
    @Operation(summary = "Register a new user account")
    public ResponseEntity<ApiResponse<UserProfileResponse>> register(
            @Valid @RequestBody RegisterRequest request,
            HttpServletRequest httpRequest
    ) {
        UserProfileResponse created = userService.register(
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(ApiResponse.ok("Account registered successfully", created));
    }

    @PostMapping("/login")
    @Operation(summary = "Authenticate user and issue JWT access + refresh tokens (or MFA challenge if MFA enabled)")
    public ResponseEntity<ApiResponse<LoginResponse>> login(
            @Valid @RequestBody LoginRequest request,
            @RequestHeader(value = "X-Token-Transport", required = false) String tokenTransport,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        LoginResponse tokens = authService.login(
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );

        if (!tokens.isMfaRequired() && tokens.getRefreshToken() != null) {
            cookieUtil.setRefreshCookie(httpResponse, tokens.getRefreshToken());
            if ("cookie".equalsIgnoreCase(tokenTransport)) {
                tokens.setRefreshToken(null);
            }
        }

        String msg = tokens.isMfaRequired()
                ? "MFA verification required"
                : "Login successful";
        return ResponseEntity.ok(ApiResponse.ok(msg, tokens));
    }

    @PostMapping("/refresh")
    @Operation(summary = "Rotate refresh token and issue a fresh JWT access token")
    public ResponseEntity<ApiResponse<LoginResponse>> refresh(
            @RequestBody(required = false) RefreshRequest request,
            @RequestHeader(value = "X-Token-Transport", required = false) String tokenTransport,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        String rawRefreshToken = request != null ? request.getRefreshToken() : null;
        String audience = request != null ? request.getAudience() : null;

        if (rawRefreshToken == null || rawRefreshToken.isBlank()) {
            cookieUtil.verifyCookieOriginIfBrowser(httpRequest);
            rawRefreshToken = cookieUtil.readRefreshCookie(httpRequest)
                    .orElseThrow(() -> new InvalidTokenException("Refresh token is required"));
        }

        LoginResponse rotated = authService.refresh(
                rawRefreshToken,
                audience,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );

        cookieUtil.setRefreshCookie(httpResponse, rotated.getRefreshToken());
        if ("cookie".equalsIgnoreCase(tokenTransport)) {
            rotated.setRefreshToken(null);
        }

        return ResponseEntity.ok(ApiResponse.ok("Token refreshed successfully", rotated));
    }

    @PostMapping("/logout")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Log out current session (revokes refresh token & current access token jti)")
    public ResponseEntity<ApiResponse<Void>> logout(
            Authentication authentication,
            @RequestBody(required = false) LogoutRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        String rawRefresh = request != null ? request.getRefreshToken() : null;
        if (rawRefresh == null || rawRefresh.isBlank()) {
            rawRefresh = cookieUtil.readRefreshCookie(httpRequest).orElse(null);
        }

        String accessToken = extractBearerToken(httpRequest);
        authService.logout(
                authentication.getName(),
                accessToken,
                rawRefresh,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );

        cookieUtil.clearRefreshCookie(httpResponse);
        httpResponse.setHeader("Clear-Site-Data", "\"cookies\", \"storage\"");
        return ResponseEntity.ok(ApiResponse.ok("Logged out successfully"));
    }

    @PostMapping("/logout-all")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Revoke all active sessions and invalidate all previously issued access tokens")
    public ResponseEntity<ApiResponse<Void>> logoutAll(
            Authentication authentication,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        String accessToken = extractBearerToken(httpRequest);
        authService.logoutAll(
                authentication.getName(),
                accessToken,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );

        cookieUtil.clearRefreshCookie(httpResponse);
        httpResponse.setHeader("Clear-Site-Data", "\"cookies\", \"storage\"");
        return ResponseEntity.ok(ApiResponse.ok("All sessions logged out successfully"));
    }

    @GetMapping("/me")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Get current authenticated principal profile, roles, and permissions")
    public ResponseEntity<ApiResponse<UserProfileResponse>> me(Authentication authentication) {
        return ResponseEntity.ok(ApiResponse.ok("Authenticated user fetched",
                userService.getProfile(authentication.getName())));
    }

    @GetMapping("/sessions")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "List active refresh sessions for the authenticated user")
    public ResponseEntity<ApiResponse<List<SessionResponse>>> sessions(Authentication authentication) {
        var user = userService.findByUsername(authentication.getName());
        return ResponseEntity.ok(ApiResponse.ok("Active sessions fetched",
                refreshTokenService.getActiveSessions(user)));
    }

    @DeleteMapping("/sessions/{familyId}")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Revoke a specific owned session by sessionId")
    public ResponseEntity<ApiResponse<Void>> revokeSession(
            Authentication authentication,
            @PathVariable String familyId
    ) {
        var user = userService.findByUsername(authentication.getName());
        int revoked = refreshTokenService.revokeFamilyForUser(familyId, user, "USER_REVOKED");
        if (revoked == 0) {
            throw new BadRequestException("SESSION_NOT_FOUND", "Active session not found");
        }
        return ResponseEntity.ok(ApiResponse.ok("Session revoked"));
    }

    private String extractBearerToken(HttpServletRequest request) {
        String header = request.getHeader("Authorization");
        if (header != null && header.startsWith("Bearer ")) {
            return header.substring(7).trim();
        }
        return null;
    }
}
