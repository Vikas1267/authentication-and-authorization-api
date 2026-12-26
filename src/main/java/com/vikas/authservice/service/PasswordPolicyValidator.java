package com.vikas.authservice.service;

import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.Set;

@Component
public class PasswordPolicyValidator {

    private static final Set<String> COMMON_BREACHED_PASSWORDS = Set.of(
            "password", "password123", "12345678", "123456789", "1234567890",
            "qwerty123", "admin123", "letmein1", "welcome1", "p@ssw0rd",
            "passw0rd", "abc12345", "iloveyou", "admin1234"
    );

    public void validate(String password) {
        if (password == null || password.isBlank()) {
            throw new BadRequestException("WEAK_PASSWORD", "Password must not be blank");
        }
        byte[] utf8Bytes = password.getBytes(StandardCharsets.UTF_8);
        if (utf8Bytes.length > 72) {
            throw new BadRequestException("PASSWORD_TOO_LONG", "Password must not exceed 72 UTF-8 bytes");
        }
        if (password.length() < 8) {
            throw new BadRequestException("WEAK_PASSWORD", "Password must be at least 8 characters long");
        }
        if (COMMON_BREACHED_PASSWORDS.contains(password.toLowerCase())) {
            throw new BadRequestException("COMPROMISED_PASSWORD", "Password is too common; please choose a stronger password");
        }

        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasDigit = false;
        boolean hasSpecial = false;

        for (char c : password.toCharArray()) {
            if (Character.isUpperCase(c)) hasUpper = true;
            else if (Character.isLowerCase(c)) hasLower = true;
            else if (Character.isDigit(c)) hasDigit = true;
            else if (!Character.isWhitespace(c)) hasSpecial = true;
        }

        if (!(hasUpper && hasLower && hasDigit && hasSpecial)) {
            throw new BadRequestException(
                    "WEAK_PASSWORD",
                    "Password must include at least one uppercase letter, one lowercase letter, one digit, and one special character"
            );
        }
    }
}
