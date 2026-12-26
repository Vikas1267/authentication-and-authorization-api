package com.vikas.authservice.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

import java.util.List;

public final class MfaDtos {

    private MfaDtos() {}

    public record MfaSetupResponse(
            String secret,
            String otpauthUri
    ) {}

    public record EnableMfaRequest(
            @NotBlank(message = "Current password is required")
            @Size(max = 72)
            String currentPassword,
            @NotBlank(message = "6-digit TOTP code is required")
            String code
    ) {}

    public record MfaEnabledResponse(
            boolean mfaEnabled,
            List<String> recoveryCodes
    ) {}

    public record VerifyMfaRequest(
            @NotBlank(message = "mfaToken is required")
            String mfaToken,
            @NotBlank(message = "TOTP code or recovery code is required")
            String code
    ) {}

    public record DisableMfaRequest(
            @NotBlank(message = "Current password is required")
            @Size(max = 72)
            String currentPassword,
            @NotBlank(message = "TOTP code or recovery code is required")
            String code
    ) {}
}
