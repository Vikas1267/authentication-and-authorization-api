package com.vikas.authservice.controller;

import com.vikas.authservice.dto.ApiResponse;
import com.vikas.authservice.dto.LoginResponse;
import com.vikas.authservice.dto.MfaDtos.*;
import com.vikas.authservice.security.CookieUtil;
import com.vikas.authservice.service.AuditService;
import com.vikas.authservice.service.MfaService;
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
@RequestMapping("/auth/mfa")
@Tag(name = "Multi-Factor Authentication (TOTP MFA)", description = "RFC 6238 TOTP setup, verification, recovery codes, and MFA lifecycle")
public class MfaController {

    private final MfaService mfaService;
    private final CookieUtil cookieUtil;

    public MfaController(MfaService mfaService, CookieUtil cookieUtil) {
        this.mfaService = mfaService;
        this.cookieUtil = cookieUtil;
    }

    @PostMapping("/setup")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Generate a pending TOTP secret and otpauth:// URI for authenticator app enrollment")
    public ResponseEntity<ApiResponse<MfaSetupResponse>> setup(Authentication authentication) {
        return ResponseEntity.ok(ApiResponse.ok(
                "MFA setup initialized; confirm with password and 6-digit TOTP code via /auth/mfa/enable",
                mfaService.setupMfa(authentication.getName())
        ));
    }

    @PostMapping("/enable")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Confirm and activate TOTP MFA; returns 8 single-use recovery codes once")
    public ResponseEntity<ApiResponse<MfaEnabledResponse>> enable(
            Authentication authentication,
            @Valid @RequestBody EnableMfaRequest request,
            HttpServletRequest httpRequest
    ) {
        MfaEnabledResponse enabled = mfaService.enableMfa(
                authentication.getName(),
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("MFA enabled. Store your recovery codes securely.", enabled));
    }

    @PostMapping("/verify")
    @Operation(summary = "Complete two-step login by submitting mfaToken and a 6-digit TOTP or recovery code")
    public ResponseEntity<ApiResponse<LoginResponse>> verify(
            @Valid @RequestBody VerifyMfaRequest request,
            @RequestHeader(value = "X-Token-Transport", required = false) String tokenTransport,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        LoginResponse tokens = mfaService.verifyMfaChallenge(
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        cookieUtil.setRefreshCookie(httpResponse, tokens.getRefreshToken());
        if ("cookie".equalsIgnoreCase(tokenTransport)) {
            tokens.setRefreshToken(null);
        }
        return ResponseEntity.ok(ApiResponse.ok("MFA verified; login complete", tokens));
    }

    @PostMapping("/disable")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Disable MFA (requires current password and active TOTP or recovery code)")
    public ResponseEntity<ApiResponse<Void>> disable(
            Authentication authentication,
            @Valid @RequestBody DisableMfaRequest request,
            HttpServletRequest httpRequest
    ) {
        mfaService.disableMfa(
                authentication.getName(),
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("MFA disabled"));
    }

    @PostMapping("/recovery-codes/regenerate")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "Regenerate 8 single-use recovery codes (requires password and active TOTP code)")
    public ResponseEntity<ApiResponse<MfaEnabledResponse>> regenerateRecoveryCodes(
            Authentication authentication,
            @Valid @RequestBody EnableMfaRequest request,
            HttpServletRequest httpRequest
    ) {
        MfaEnabledResponse response = mfaService.regenerateRecoveryCodes(
                authentication.getName(),
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Recovery codes regenerated", response));
    }
}
