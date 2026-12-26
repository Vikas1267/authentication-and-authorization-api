package com.vikas.authservice.exception;

import org.springframework.http.HttpStatus;

public class AuthExceptions {

    private AuthExceptions() {}

    public static class AuthenticationFailedException extends ApiException {
        public AuthenticationFailedException(String message) {
            super(HttpStatus.UNAUTHORIZED, "AUTHENTICATION_FAILED", message);
        }
    }

    public static class InvalidTokenException extends ApiException {
        public InvalidTokenException(String message) {
            super(HttpStatus.UNAUTHORIZED, "INVALID_TOKEN", message);
        }
    }

    public static class TokenReuseDetectedException extends ApiException {
        public TokenReuseDetectedException(String message) {
            super(HttpStatus.UNAUTHORIZED, "REFRESH_TOKEN_REUSE_DETECTED", message);
        }
    }

    public static class AccountLockedException extends ApiException {
        public AccountLockedException(String message) {
            super(HttpStatus.LOCKED, "ACCOUNT_LOCKED", message);
        }
    }

    public static class AccountDisabledException extends ApiException {
        public AccountDisabledException(String message) {
            super(HttpStatus.FORBIDDEN, "ACCOUNT_DISABLED", message);
        }
    }

    public static class EmailNotVerifiedException extends ApiException {
        public EmailNotVerifiedException(String message) {
            super(HttpStatus.FORBIDDEN, "EMAIL_NOT_VERIFIED", message);
        }
    }

    public static class InvalidClientException extends ApiException {
        public InvalidClientException(String message) {
            super(HttpStatus.UNAUTHORIZED, "INVALID_CLIENT", message);
        }
    }

    public static class ResourceNotFoundException extends ApiException {
        public ResourceNotFoundException(String message) {
            super(HttpStatus.NOT_FOUND, "NOT_FOUND", message);
        }
    }

    public static class ConflictException extends ApiException {
        public ConflictException(String message) {
            super(HttpStatus.CONFLICT, "CONFLICT", message);
        }
    }

    public static class BadRequestException extends ApiException {
        public BadRequestException(String errorCode, String message) {
            super(HttpStatus.BAD_REQUEST, errorCode, message);
        }
    }

    public static class ForbiddenException extends ApiException {
        public ForbiddenException(String message) {
            super(HttpStatus.FORBIDDEN, "FORBIDDEN", message);
        }
    }
}
