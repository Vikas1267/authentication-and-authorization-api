package com.vikas.authservice.controller;

import com.vikas.authservice.dto.*;
import com.vikas.authservice.security.CookieUtil;
import com.vikas.authservice.service.AuditService;
import com.vikas.authservice.service.UserService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
@Tag(name = "Account Recovery & Verification", description = "Password management, forgot/reset password, and email verification")
public class AccountRecoveryController {

    private final UserService userService;
    private final CookieUtil cookieUtil;

    public AccountRecoveryController(UserService userService, CookieUtil cookieUtil) {
        this.userService = userService;
        this.cookieUtil = cookieUtil;
    }

    @PostMapping("/change-password")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Change password for authenticated user and revoke all existing sessions")
    public ResponseEntity<ApiResponse<Void>> changePassword(
            Authentication authentication,
            @Valid @RequestBody ChangePasswordRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        userService.changePassword(
                authentication.getName(),
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        cookieUtil.clearRefreshCookie(httpResponse);
        return ResponseEntity.ok(ApiResponse.ok("Password changed successfully. Please log in again."));
    }

    @PostMapping("/forgot-password")
    @Operation(summary = "Initiate password reset (anti-enumeration safe)")
    public ResponseEntity<ApiResponse<Void>> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request,
            HttpServletRequest httpRequest
    ) {
        userService.initiatePasswordReset(
                request.getEmail(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok(
                "If an account with that email exists, password reset instructions have been sent."
        ));
    }

    @PostMapping("/reset-password")
    @Operation(summary = "Complete password reset using single-use reset token")
    public ResponseEntity<ApiResponse<Void>> resetPassword(
            @Valid @RequestBody ResetPasswordRequest request,
            HttpServletRequest httpRequest
    ) {
        userService.resetPassword(
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Password reset successfully"));
    }

    @PostMapping("/verify-email")
    @Operation(summary = "Verify user email address using verification token")
    public ResponseEntity<ApiResponse<Void>> verifyEmail(
            @Valid @RequestBody VerifyEmailRequest request,
            HttpServletRequest httpRequest
    ) {
        userService.verifyEmail(
                request.getToken(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Email verified successfully"));
    }

    @PostMapping("/resend-verification")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Resend verification token for authenticated user")
    public ResponseEntity<ApiResponse<Void>> resendVerification(
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        userService.resendEmailVerification(
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Verification email dispatched if account is unverified"));
    }
}
