package com.vikas.authservice.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import org.slf4j.MDC;

import java.time.Instant;
import java.util.Map;

@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiResponse<T> {

    private final boolean success;
    private final String message;
    private final String errorCode;
    private final T data;
    private final Map<String, String> errors;
    private final Instant timestamp;
    private final String path;
    private final String requestId;

    public ApiResponse(boolean success, String message, T data) {
        this(success, message, null, data, null, Instant.now(), null, MDC.get("requestId"));
    }

    public ApiResponse(
            boolean success,
            String message,
            String errorCode,
            T data,
            Map<String, String> errors,
            Instant timestamp,
            String path
    ) {
        this(success, message, errorCode, data, errors, timestamp, path, MDC.get("requestId"));
    }

    public ApiResponse(
            boolean success,
            String message,
            String errorCode,
            T data,
            Map<String, String> errors,
            Instant timestamp,
            String path,
            String requestId
    ) {
        this.success = success;
        this.message = message;
        this.errorCode = errorCode;
        this.data = data;
        this.errors = errors;
        this.timestamp = timestamp != null ? timestamp : Instant.now();
        this.path = path;
        this.requestId = requestId;
    }

    public static <T> ApiResponse<T> ok(String message, T data) {
        return new ApiResponse<>(true, message, null, data, null, Instant.now(), null);
    }

    public static <T> ApiResponse<T> ok(String message) {
        return new ApiResponse<>(true, message, null, null, null, Instant.now(), null);
    }

    public static <T> ApiResponse<T> error(String message, String errorCode, String path) {
        return new ApiResponse<>(false, message, errorCode, null, null, Instant.now(), path);
    }

    public static <T> ApiResponse<T> validationError(String message, Map<String, String> errors, String path) {
        return new ApiResponse<>(false, message, "VALIDATION_ERROR", null, errors, Instant.now(), path);
    }

    public boolean isSuccess() { return success; }
    public String getMessage() { return message; }
    public String getErrorCode() { return errorCode; }
    public T getData() { return data; }
    public Map<String, String> getErrors() { return errors; }
    public Instant getTimestamp() { return timestamp; }
    public String getPath() { return path; }
    public String getRequestId() { return requestId; }
}
