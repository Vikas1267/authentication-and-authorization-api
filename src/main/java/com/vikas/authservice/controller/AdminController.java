package com.vikas.authservice.controller;

import com.vikas.authservice.dto.AdminDtos.*;
import com.vikas.authservice.dto.ApiResponse;
import com.vikas.authservice.dto.UserProfileResponse;
import com.vikas.authservice.service.AdminService;
import com.vikas.authservice.service.ApiKeyService;
import com.vikas.authservice.service.AuditService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.web.PageableDefault;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/admin")
@PreAuthorize("hasRole('ADMIN')")
@Tag(name = "Admin & Governance", description = "RBAC user management, role/permission creation, OAuth2 client registration, key rotation, and security audit logs")
public class AdminController {

    private final AdminService adminService;
    private final ApiKeyService apiKeyService;

    public AdminController(AdminService adminService, ApiKeyService apiKeyService) {
        this.adminService = adminService;
        this.apiKeyService = apiKeyService;
    }

    @GetMapping("/dashboard")
    @PreAuthorize("hasAuthority('admin:dashboard')")
    @Operation(summary = "Get admin dashboard metrics")
    public ResponseEntity<ApiResponse<DashboardSummaryResponse>> adminDashboard(Authentication authentication) {
        return ResponseEntity.ok(ApiResponse.ok(
                "Admin dashboard accessed",
                adminService.getDashboardSummary(authentication.getName())
        ));
    }

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('users:read')")
    @Operation(summary = "List registered users (paginated)")
    public ResponseEntity<ApiResponse<Page<UserProfileResponse>>> listUsers(
            @PageableDefault(size = 20) Pageable pageable
    ) {
        return ResponseEntity.ok(ApiResponse.ok("Users fetched", adminService.listUsers(pageable)));
    }

    @PutMapping("/users/{publicId}/roles")
    @PreAuthorize("hasAuthority('users:write')")
    @Operation(summary = "Assign roles to a user (bumps token version)")
    public ResponseEntity<ApiResponse<UserProfileResponse>> assignRoles(
            @PathVariable String publicId,
            @Valid @RequestBody AssignRolesRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        UserProfileResponse updated = adminService.assignRoles(
                publicId,
                request,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("User roles updated", updated));
    }

    @PatchMapping("/users/{publicId}/status")
    @PreAuthorize("hasAuthority('users:write')")
    @Operation(summary = "Enable/disable, lock/unlock, or revoke all sessions for a user")
    public ResponseEntity<ApiResponse<UserProfileResponse>> updateUserStatus(
            @PathVariable String publicId,
            @RequestBody UpdateUserStatusRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        UserProfileResponse updated = adminService.updateUserStatus(
                publicId,
                request,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("User status updated", updated));
    }

    @GetMapping("/roles")
    @PreAuthorize("hasAuthority('roles:manage')")
    @Operation(summary = "List all roles and their permissions")
    public ResponseEntity<ApiResponse<List<RoleResponse>>> listRoles() {
        return ResponseEntity.ok(ApiResponse.ok("Roles fetched", adminService.listRoles()));
    }

    @PostMapping("/roles")
    @PreAuthorize("hasAuthority('roles:manage')")
    @Operation(summary = "Create a new role with permissions")
    public ResponseEntity<ApiResponse<RoleResponse>> createRole(
            @Valid @RequestBody CreateRoleRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        RoleResponse created = adminService.createRole(
                request,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("Role created", created));
    }

    @GetMapping("/permissions")
    @PreAuthorize("hasAuthority('roles:manage')")
    @Operation(summary = "List all system permissions")
    public ResponseEntity<ApiResponse<List<PermissionResponse>>> listPermissions() {
        return ResponseEntity.ok(ApiResponse.ok("Permissions fetched", adminService.listPermissions()));
    }

    @GetMapping("/clients")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "List registered frontend & backend OAuth2/service clients")
    public ResponseEntity<ApiResponse<List<ClientResponse>>> listClients() {
        return ResponseEntity.ok(ApiResponse.ok("Clients fetched", adminService.listClients()));
    }

    @PostMapping("/clients")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "Register a new frontend or backend ServiceClient")
    public ResponseEntity<ApiResponse<ClientCreatedResponse>> createClient(
            @Valid @RequestBody CreateClientRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        ClientCreatedResponse created = adminService.createClient(
                request,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("Client registered", created));
    }

    @DeleteMapping("/clients/{clientId}")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "Delete a registered ServiceClient")
    public ResponseEntity<ApiResponse<Void>> deleteClient(
            @PathVariable String clientId,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        adminService.deleteClient(
                clientId,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Client deleted"));
    }

    @PostMapping("/keys/rotate")
    @PreAuthorize("hasAuthority('keys:rotate')")
    @Operation(summary = "Rotate active RSA signing key while keeping prior public keys in JWKS for zero-downtime rollover")
    public ResponseEntity<ApiResponse<RotateKeyResponse>> rotateSigningKey(
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        RotateKeyResponse rotated = adminService.rotateSigningKey(
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("Signing key rotated", rotated));
    }

    @GetMapping("/audit-logs")
    @PreAuthorize("hasAuthority('audit:read')")
    @Operation(summary = "Query security audit log events")
    public ResponseEntity<ApiResponse<Page<AuditLogResponse>>> auditLogs(
            @PageableDefault(size = 25) Pageable pageable
    ) {
        return ResponseEntity.ok(ApiResponse.ok("Audit logs fetched", adminService.getAuditLogs(pageable)));
    }

    @GetMapping("/api-keys")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "List scoped backend API keys (paginated)")
    public ResponseEntity<ApiResponse<Page<ApiKeyResponse>>> listApiKeys(
            @PageableDefault(size = 20) Pageable pageable
    ) {
        return ResponseEntity.ok(ApiResponse.ok("API keys fetched", apiKeyService.listApiKeys(pageable)));
    }

    @PostMapping("/api-keys")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "Create a scoped backend API key (rawKey is shown once)")
    public ResponseEntity<ApiResponse<ApiKeyCreatedResponse>> createApiKey(
            @Valid @RequestBody CreateApiKeyRequest request,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        ApiKeyCreatedResponse created = apiKeyService.createApiKey(
                request,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.status(HttpStatus.CREATED).body(ApiResponse.ok("API key created", created));
    }

    @DeleteMapping("/api-keys/{id}")
    @PreAuthorize("hasAuthority('clients:manage')")
    @Operation(summary = "Revoke a scoped backend API key")
    public ResponseEntity<ApiResponse<Void>> revokeApiKey(
            @PathVariable Long id,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        apiKeyService.revokeApiKey(
                id,
                authentication.getName(),
                AuditService.extractClientIp(httpRequest),
                AuditService.extractUserAgent(httpRequest)
        );
        return ResponseEntity.ok(ApiResponse.ok("API key revoked"));
    }
}
