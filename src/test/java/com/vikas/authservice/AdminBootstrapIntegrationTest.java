package com.vikas.authservice;

import com.vikas.authservice.entity.User;
import com.vikas.authservice.repository.UserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("dev")
@TestPropertySource(properties = {
        "app.seed.enabled=false",
        "app.bootstrap-admin.username=ops_admin",
        "app.bootstrap-admin.email=ops@example.com",
        "app.bootstrap-admin.password=OpsAdmin@2026!",
        "app.cors.allowed-origins=http://localhost:*,https://*.vercel.app"
})
class AdminBootstrapIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private UserRepository userRepository;

    @Test
    void bootstrapAdminCreatesVerifiedAdminWhenConfiguredWithoutDemoSeed() throws Exception {
        User opsAdmin = userRepository.findByUsernameIgnoreCase("ops_admin").orElseThrow();
        assertThat(opsAdmin.isEmailVerified()).isTrue();
        assertThat(opsAdmin.getRoles()).extracting(r -> r.getName()).contains("ROLE_ADMIN", "ROLE_USER");

        mockMvc.perform(post("/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"usernameOrEmail":"ops_admin","password":"OpsAdmin@2026!"}
                                """))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.data.accessToken").isNotEmpty());

        mockMvc.perform(options("/auth/login")
                        .header("Origin", "https://preview-app.vercel.app")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "https://preview-app.vercel.app"));

        mockMvc.perform(options("/auth/login")
                        .header("Origin", "https://vercel.app.evil.com")
                        .header("Access-Control-Request-Method", "POST"))
                .andExpect(status().isForbidden());
    }
}
