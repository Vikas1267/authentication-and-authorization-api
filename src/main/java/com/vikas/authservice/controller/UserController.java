package com.vikas.authservice.controller;

import com.vikas.authservice.dto.ApiResponse;
import com.vikas.authservice.dto.DeleteAccountRequest;
import com.vikas.authservice.dto.UpdateProfileRequest;
import com.vikas.authservice.dto.UserProfileResponse;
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
@RequestMapping("/user")
@Tag(name = "User Profile", description = "Authenticated user profile endpoints")
public class UserController {

    private final UserService userService;
    private final CookieUtil cookieUtil;

    public UserController(UserService userService, CookieUtil cookieUtil) {
        this.userService = userService;
        this.cookieUtil = cookieUtil;
    }

    @GetMapping("/profile")
    @PreAuthorize("hasRole('USER') and hasAuthority('profile:read')")
    @Operation(summary = "Get authenticated user profile")
    public ResponseEntity<ApiResponse<UserProfileResponse>> userProfile(Authentication authentication) {
        UserProfileResponse profile = userService.getProfile(authentication.getName());
        return ResponseEntity.ok(ApiResponse.ok("User profile fetched successfully", profile));
    }

    @PatchMapping("/profile")
    @PreAuthorize("hasRole('USER') and hasAuthority('profile:write')")
    @Operation(summary = "Update authenticated user profile")
    public ResponseEntity<ApiResponse<UserProfileResponse>> updateProfile(
            Authentication authentication,
            @Valid @RequestBody UpdateProfileRequest request,
            HttpServletRequest httpRequest
    ) {
        UserProfileResponse updated = userService.updateProfile(
                authentication.getName(),
                request,
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("User profile updated successfully", updated));
    }

    @DeleteMapping("/account")
    @PreAuthorize("hasRole('USER') and hasAuthority('profile:write')")
    @Operation(summary = "Self-deactivate authenticated user account (requires current password)")
    public ResponseEntity<ApiResponse<Void>> deactivateAccount(
            Authentication authentication,
            @Valid @RequestBody DeleteAccountRequest request,
            HttpServletRequest httpRequest,
            HttpServletResponse httpResponse
    ) {
        userService.deactivateAccount(
                authentication.getName(),
                request.getCurrentPassword(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        cookieUtil.clearRefreshCookie(httpResponse);
        httpResponse.setHeader("Clear-Site-Data", "\"cookies\", \"storage\"");
        return ResponseEntity.ok(ApiResponse.ok("Account deactivated successfully"));
    }
}
