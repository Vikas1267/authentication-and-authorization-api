package com.vikas.authservice.config;

import com.vikas.authservice.entity.Permission;
import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.repository.PermissionRepository;
import com.vikas.authservice.repository.RoleRepository;
import com.vikas.authservice.repository.ServiceClientRepository;
import com.vikas.authservice.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

@Configuration
public class DataInitializer {

        private static final Logger log = LoggerFactory.getLogger(DataInitializer.class);

        @Bean
        CommandLineRunner initData(
                        PermissionRepository permissionRepository,
                        RoleRepository roleRepository,
                        UserRepository userRepository,
                        ServiceClientRepository serviceClientRepository,
                        PasswordEncoder passwordEncoder,
                        AuthProperties authProperties) {
                return args -> {
                        // Always ensure baseline permissions and RBAC roles exist
                        Map<String, String> baselinePermissions = new LinkedHashMap<>();
                        baselinePermissions.put("profile:read", "Read own user profile and sessions");
                        baselinePermissions.put("profile:write", "Update own profile and credentials");
                        baselinePermissions.put("sessions:manage", "List and revoke own login sessions");
                        baselinePermissions.put("users:read", "Read user directory and statuses");
                        baselinePermissions.put("users:write", "Manage user roles, enable/disable, and lock states");
                        baselinePermissions.put("roles:manage", "Create and manage roles and permissions");
                        baselinePermissions.put("clients:manage",
                                        "Register and manage frontend/backend OAuth2 clients");
                        baselinePermissions.put("audit:read", "Read security audit logs");
                        baselinePermissions.put("keys:rotate", "Rotate asymmetric JWT signing keys");
                        baselinePermissions.put("admin:dashboard", "Access administrative overview metrics");

                        Map<String, Permission> permMap = new LinkedHashMap<>();
                        for (var entry : baselinePermissions.entrySet()) {
                                Permission p = permissionRepository.findByName(entry.getKey())
                                                .orElseGet(() -> permissionRepository.save(
                                                                new Permission(entry.getKey(), entry.getValue())));
                                permMap.put(entry.getKey(), p);
                        }

                        Role userRole = roleRepository.findByName("ROLE_USER")
                                        .orElseGet(() -> roleRepository.save(new Role(
                                                        "ROLE_USER",
                                                        "Standard authenticated user role",
                                                        Set.of(permMap.get("profile:read"),
                                                                        permMap.get("profile:write"),
                                                                        permMap.get("sessions:manage")))));

                        roleRepository.findByName("ROLE_MODERATOR")
                                        .orElseGet(() -> roleRepository.save(new Role(
                                                        "ROLE_MODERATOR",
                                                        "Moderator role with user directory read access",
                                                        Set.of(
                                                                        permMap.get("profile:read"),
                                                                        permMap.get("profile:write"),
                                                                        permMap.get("sessions:manage"),
                                                                        permMap.get("users:read"),
                                                                        permMap.get("audit:read")))));

                        Role adminRole = roleRepository.findByName("ROLE_ADMIN")
                                        .orElseGet(() -> roleRepository.save(new Role(
                                                        "ROLE_ADMIN",
                                                        "Full system administrator role",
                                                        Set.copyOf(permMap.values()))));

                        if (!authProperties.getSeed().isEnabled()) {
                                return;
                        }

                        if (userRepository.findByUsernameIgnoreCase("admin").isEmpty()) {
                                User admin = new User(
                                                "admin",
                                                "admin@authservice.local",
                                                passwordEncoder.encode(authProperties.getSeed().getAdminPassword()),
                                                "System Administrator",
                                                Set.of(adminRole));
                                admin.setEmailVerified(true);
                                userRepository.save(admin);
                        }

                        if (userRepository.findByUsernameIgnoreCase("user").isEmpty()) {
                                User user = new User(
                                                "user",
                                                "user@authservice.local",
                                                passwordEncoder.encode(authProperties.getSeed().getUserPassword()),
                                                "Standard User",
                                                Set.of(userRole));
                                user.setEmailVerified(true);
                                userRepository.save(user);
                        }

                        if (!serviceClientRepository.existsByClientId("demo-gateway")) {
                                ServiceClient gateway = new ServiceClient();
                                gateway.setClientId("demo-gateway");
                                gateway.setClientName("Demo API Gateway / Backend Verifier");
                                gateway.setClientType(ServiceClient.ClientType.CONFIDENTIAL);
                                gateway.setClientSecretHash(passwordEncoder
                                                .encode(authProperties.getSeed().getGatewayClientSecret()));
                                gateway.setAllowedGrantTypes("client_credentials");
                                gateway.setAllowedScopes("introspect authorize");
                                gateway.setAllowedAudiences("auth-api-clients,orders-api,users-api");
                                serviceClientRepository.save(gateway);
                        }

                        if (!serviceClientRepository.existsByClientId("demo-spa")) {
                                ServiceClient spa = new ServiceClient();
                                spa.setClientId("demo-spa");
                                spa.setClientName("Demo Single Page Application (PKCE)");
                                spa.setClientType(ServiceClient.ClientType.PUBLIC);
                                spa.setAllowedGrantTypes("authorization_code,refresh_token");
                                spa.setRedirectUris("http://localhost:3000/callback,http://localhost:5173/callback");
                                spa.setAllowedScopes("openid profile email profile:read profile:write");
                                spa.setAllowedAudiences("auth-api-clients,orders-api");
                                serviceClientRepository.save(spa);
                        }

                        if (!serviceClientRepository.existsByClientId("demo-backend")) {
                                ServiceClient backend = new ServiceClient();
                                backend.setClientId("demo-backend");
                                backend.setClientName("Demo Backend Microservice (M2M + BFF + Token Exchange)");
                                backend.setClientType(ServiceClient.ClientType.CONFIDENTIAL);
                                backend.setClientSecretHash(passwordEncoder
                                                .encode(authProperties.getSeed().getBackendClientSecret()));
                                backend.setAllowedGrantTypes(
                                                "authorization_code,refresh_token,client_credentials,urn:ietf:params:oauth:grant-type:token-exchange");
                                backend.setRedirectUris("http://localhost:8081/login/oauth2/code/authservice");
                                backend.setAllowedScopes(
                                                "openid profile email profile:read introspect authorize internal:read");
                                backend.setAllowedAudiences("auth-api-clients,orders-api");
                                serviceClientRepository.save(backend);
                        }

                        log.info("Development seed data initialized (users: admin, user; clients: demo-gateway, demo-spa, demo-backend)");
                };
        }
}
