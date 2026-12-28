package com.vikas.authservice.config;

import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.repository.RoleRepository;
import com.vikas.authservice.repository.UserRepository;
import com.vikas.authservice.service.PasswordPolicyValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Set;

/**
 * Creates a single initial admin account when ADMIN_BOOTSTRAP_* environment variables
 * are provided, allowing production deployments to register clients without seeding demo users.
 */
@Component
public class AdminBootstrapInitializer {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapInitializer.class);

    private final AuthProperties authProperties;
    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final PasswordPolicyValidator passwordPolicyValidator;

    public AdminBootstrapInitializer(
            AuthProperties authProperties,
            UserRepository userRepository,
            RoleRepository roleRepository,
            PasswordEncoder passwordEncoder,
            PasswordPolicyValidator passwordPolicyValidator
    ) {
        this.authProperties = authProperties;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.passwordPolicyValidator = passwordPolicyValidator;
    }

    @EventListener(ApplicationReadyEvent.class)
    @Transactional
    public void bootstrapAdminIfConfigured() {
        AuthProperties.BootstrapAdmin cfg = authProperties.getBootstrapAdmin();
        String username = cfg.getUsername() != null ? cfg.getUsername().trim() : "";
        String password = cfg.getPassword() != null ? cfg.getPassword() : "";
        if (username.isEmpty() || password.isEmpty()) {
            return;
        }

        String email = (cfg.getEmail() != null && !cfg.getEmail().isBlank())
                ? cfg.getEmail().trim().toLowerCase()
                : username.toLowerCase() + "@localhost.localdomain";

        if (userRepository.existsByUsernameIgnoreCase(username) || userRepository.existsByEmailIgnoreCase(email)) {
            return;
        }

        passwordPolicyValidator.validate(password);

        Role userRole = roleRepository.findByName("ROLE_USER")
                .orElseThrow(() -> new IllegalStateException("Baseline ROLE_USER not initialized"));
        Role adminRole = roleRepository.findByName("ROLE_ADMIN")
                .orElseThrow(() -> new IllegalStateException("Baseline ROLE_ADMIN not initialized"));

        User admin = new User(
                username,
                email,
                passwordEncoder.encode(password),
                cfg.getFullName(),
                Set.of(userRole, adminRole)
        );
        admin.setEmailVerified(true);
        admin.setPasswordChangedAt(Instant.now());
        userRepository.save(admin);

        log.info("Created bootstrap administrator account '{}'", username);
    }
}
