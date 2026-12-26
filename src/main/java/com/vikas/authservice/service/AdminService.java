package com.vikas.authservice.service;

import com.vikas.authservice.dto.AdminDtos.*;
import com.vikas.authservice.dto.UserProfileResponse;
import com.vikas.authservice.entity.Permission;
import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import com.vikas.authservice.exception.AuthExceptions.ConflictException;
import com.vikas.authservice.exception.AuthExceptions.ResourceNotFoundException;
import com.vikas.authservice.repository.*;
import com.vikas.authservice.security.JwkKeyService;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class AdminService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PermissionRepository permissionRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenService refreshTokenService;
    private final ServiceClientRepository serviceClientRepository;
    private final AuditLogRepository auditLogRepository;
    private final JwkKeyService jwkKeyService;
    private final PasswordEncoder passwordEncoder;
    private final TokenStateCacheService tokenStateCacheService;
    private final AuditService auditService;

    public AdminService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            PermissionRepository permissionRepository,
            RefreshTokenRepository refreshTokenRepository,
            RefreshTokenService refreshTokenService,
            ServiceClientRepository serviceClientRepository,
            AuditLogRepository auditLogRepository,
            JwkKeyService jwkKeyService,
            PasswordEncoder passwordEncoder,
            TokenStateCacheService tokenStateCacheService,
            AuditService auditService
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.permissionRepository = permissionRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.refreshTokenService = refreshTokenService;
        this.serviceClientRepository = serviceClientRepository;
        this.auditLogRepository = auditLogRepository;
        this.jwkKeyService = jwkKeyService;
        this.passwordEncoder = passwordEncoder;
        this.tokenStateCacheService = tokenStateCacheService;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public DashboardSummaryResponse getDashboardSummary(String adminUsername) {
        return new DashboardSummaryResponse(
                adminUsername,
                userRepository.count(),
                refreshTokenRepository.countByRevokedFalseAndExpiryDateAfter(Instant.now()),
                serviceClientRepository.count(),
                roleRepository.count(),
                jwkKeyService.getActiveKeyIds()
        );
    }

    @Transactional(readOnly = true)
    public Page<UserProfileResponse> listUsers(Pageable pageable) {
        return userRepository.findAll(pageable).map(UserService::toProfileResponse);
    }

    @Transactional
    public UserProfileResponse assignRoles(String userPublicId, AssignRolesRequest request, String actor, String ip, String ua) {
        User user = userRepository.findByPublicId(userPublicId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        Set<Role> resolvedRoles = new HashSet<>();
        for (String roleName : request.roles()) {
            String normalized = roleName.trim().toUpperCase(Locale.ROOT);
            if (!normalized.startsWith("ROLE_")) {
                normalized = "ROLE_" + normalized;
            }
            String finalName = normalized;
            Role role = roleRepository.findByName(finalName)
                    .orElseThrow(() -> new ResourceNotFoundException("Role not found: " + finalName));
            resolvedRoles.add(role);
        }

        user.setRoles(resolvedRoles);
        user.setTokenVersion(user.getTokenVersion() + 1);
        User saved = userRepository.save(user);
        tokenStateCacheService.evictUserState(saved.getPublicId());

        auditService.log("ADMIN_ROLES_UPDATED", saved.getUsername(), saved.getPublicId(), ip, ua, true,
                "Updated roles by " + actor + " to " + resolvedRoles.stream().map(Role::getName).toList());
        return UserService.toProfileResponse(saved);
    }

    @Transactional
    public UserProfileResponse updateUserStatus(String userPublicId, UpdateUserStatusRequest request, String actor, String ip, String ua) {
        User user = userRepository.findByPublicId(userPublicId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (request.enabled() != null) {
            user.setEnabled(request.enabled());
            if (!request.enabled()) {
                user.setTokenVersion(user.getTokenVersion() + 1);
                refreshTokenService.revokeAllByUser(user, "ADMIN_DISABLED");
            }
        }
        if (request.accountLocked() != null) {
            user.setAccountLocked(request.accountLocked());
            if (Boolean.FALSE.equals(request.accountLocked())) {
                user.setLockedUntil(null);
                user.setFailedLoginAttempts(0);
            } else {
                user.setLockedUntil(null);
                user.setTokenVersion(user.getTokenVersion() + 1);
                refreshTokenService.revokeAllByUser(user, "ADMIN_LOCKED");
            }
        }
        if (Boolean.TRUE.equals(request.revokeAllSessions())) {
            user.setTokenVersion(user.getTokenVersion() + 1);
            refreshTokenService.revokeAllByUser(user, "ADMIN_REVOKED");
        }

        User saved = userRepository.save(user);
        tokenStateCacheService.evictUserState(saved.getPublicId());
        auditService.log("ADMIN_USER_STATUS_UPDATED", saved.getUsername(), saved.getPublicId(), ip, ua, true,
                "Updated by " + actor);
        return UserService.toProfileResponse(saved);
    }

    @Transactional(readOnly = true)
    public List<RoleResponse> listRoles() {
        return roleRepository.findAll().stream()
                .map(r -> new RoleResponse(
                        r.getId(),
                        r.getName(),
                        r.getDescription(),
                        r.getPermissions().stream().map(Permission::getName).sorted().toList()
                ))
                .toList();
    }

    @Transactional
    public RoleResponse createRole(CreateRoleRequest request, String actor, String ip, String ua) {
        String roleName = request.name().trim().toUpperCase(Locale.ROOT);
        if (!roleName.startsWith("ROLE_")) {
            roleName = "ROLE_" + roleName;
        }
        if (roleRepository.findByName(roleName).isPresent()) {
            throw new ConflictException("Role already exists: " + roleName);
        }
        Set<Permission> permissions = new HashSet<>();
        if (request.permissions() != null) {
            for (String permName : request.permissions()) {
                Permission p = permissionRepository.findByName(permName.trim())
                        .orElseThrow(() -> new ResourceNotFoundException("Permission not found: " + permName));
                permissions.add(p);
            }
        }
        Role saved = roleRepository.save(new Role(roleName, request.description(), permissions));
        auditService.log("ADMIN_ROLE_CREATED", actor, null, ip, ua, true, "Created role=" + saved.getName());
        return new RoleResponse(saved.getId(), saved.getName(), saved.getDescription(),
                saved.getPermissions().stream().map(Permission::getName).sorted().toList());
    }

    @Transactional(readOnly = true)
    public List<PermissionResponse> listPermissions() {
        return permissionRepository.findAll().stream()
                .map(p -> new PermissionResponse(p.getId(), p.getName(), p.getDescription()))
                .toList();
    }

    @Transactional(readOnly = true)
    public List<ClientResponse> listClients() {
        return serviceClientRepository.findAll().stream().map(this::toClientResponse).toList();
    }

    @Transactional
    public ClientCreatedResponse createClient(CreateClientRequest request, String actor, String ip, String ua) {
        String clientId = request.clientId().trim();
        if (serviceClientRepository.existsByClientId(clientId)) {
            throw new ConflictException("Client already exists: " + clientId);
        }

        ServiceClient client = new ServiceClient();
        client.setClientId(clientId);
        client.setClientName(request.clientName().trim());
        client.setClientType(request.clientType());
        client.setAllowedGrantTypes(request.allowedGrantTypes().trim());
        client.setRedirectUris(request.redirectUris());
        client.setAllowedScopes(request.allowedScopes());
        client.setAllowedAudiences(request.allowedAudiences());

        String rawSecret = null;
        if (request.clientType() == ServiceClient.ClientType.CONFIDENTIAL) {
            rawSecret = TokenHashUtil.generateOpaqueToken(32);
            client.setClientSecretHash(passwordEncoder.encode(rawSecret));
        } else if (client.getGrantTypesSet().contains("client_credentials")) {
            throw new BadRequestException("INVALID_CLIENT_CONFIG", "PUBLIC clients cannot use client_credentials grant");
        }

        ServiceClient saved = serviceClientRepository.save(client);
        auditService.log("ADMIN_CLIENT_CREATED", actor, null, ip, ua, true, "Created client=" + saved.getClientId());
        return new ClientCreatedResponse(toClientResponse(saved), rawSecret);
    }

    @Transactional
    public void deleteClient(String clientId, String actor, String ip, String ua) {
        ServiceClient client = serviceClientRepository.findByClientId(clientId)
                .orElseThrow(() -> new ResourceNotFoundException("Client not found: " + clientId));
        serviceClientRepository.delete(client);
        auditService.log("ADMIN_CLIENT_DELETED", actor, null, ip, ua, true, "Deleted client=" + clientId);
    }

    public RotateKeyResponse rotateSigningKey(String actor, String ip, String ua) {
        var newKey = jwkKeyService.rotateKey();
        auditService.log("ADMIN_KEY_ROTATED", actor, null, ip, ua, true, "New active kid=" + newKey.getKeyID());
        return new RotateKeyResponse(newKey.getKeyID(), jwkKeyService.getActiveKeyIds());
    }

    @Transactional(readOnly = true)
    public Page<AuditLogResponse> getAuditLogs(Pageable pageable) {
        return auditLogRepository.findAllByOrderByTimestampDesc(pageable)
                .map(a -> new AuditLogResponse(
                        a.getId(),
                        a.getEventType(),
                        a.getUsername(),
                        a.getUserPublicId(),
                        a.getIpAddress(),
                        a.getUserAgent(),
                        a.isSuccess(),
                        a.getDetails(),
                        a.getTimestamp()
                ));
    }

    private ClientResponse toClientResponse(ServiceClient c) {
        return new ClientResponse(
                c.getClientId(),
                c.getClientName(),
                c.getClientType(),
                c.getAllowedGrantTypes(),
                c.getRedirectUris(),
                c.getAllowedScopes(),
                c.getAllowedAudiences(),
                c.isEnabled(),
                c.getCreatedAt()
        );
    }
}
