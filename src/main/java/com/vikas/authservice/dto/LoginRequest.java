package com.vikas.authservice.dto;

import com.fasterxml.jackson.annotation.JsonAlias;
import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public class LoginRequest {

    @Schema(example = "vikas_demo")
    @NotBlank(message = "Username or email is required")
    @Size(max = 150, message = "Username or email is too long")
    @JsonAlias({"username", "email"})
    private String usernameOrEmail;

    @Schema(example = "Strong@Password1")
    @NotBlank(message = "Password is required")
    @Size(max = 72, message = "Password must not exceed 72 characters")
    private String password;

    @Schema(example = "", description = "Optional registered OAuth2 client ID; leave blank for normal login", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    private String clientId;

    @Schema(example = "auth-api-clients", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    private String audience;

    public String getUsernameOrEmail() { return usernameOrEmail; }
    public void setUsernameOrEmail(String usernameOrEmail) { this.usernameOrEmail = usernameOrEmail; }

    public String getUsername() { return usernameOrEmail; }
    public void setUsername(String username) { this.usernameOrEmail = username; }

    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }

    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
}
