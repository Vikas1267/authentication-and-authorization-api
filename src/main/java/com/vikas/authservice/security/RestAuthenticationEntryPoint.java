package com.vikas.authservice.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.vikas.authservice.dto.ApiResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

@Component
public class RestAuthenticationEntryPoint implements AuthenticationEntryPoint {

    public static final String JWT_ERROR_ATTRIBUTE = "jwt_auth_error";

    private final ObjectMapper objectMapper;

    public RestAuthenticationEntryPoint(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException
    ) throws IOException {
        Object attr = request.getAttribute(JWT_ERROR_ATTRIBUTE);
        String message = attr != null ? attr.toString() : "Authentication is required to access this resource";

        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setHeader(HttpHeaders.WWW_AUTHENTICATE,
                attr != null ? "Bearer error=\"invalid_token\", error_description=\"" + message + "\"" : "Bearer");
        response.setHeader(HttpHeaders.CACHE_CONTROL, "no-store");

        ApiResponse<Void> body = ApiResponse.error(message, "UNAUTHORIZED", request.getRequestURI());
        objectMapper.writeValue(response.getOutputStream(), body);
    }
}
