package com.vikas.authservice.controller;

import com.vikas.authservice.dto.ApiResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "Protected Sample Endpoints")
public class TestController {

    @GetMapping("/secure")
    @Operation(summary = "JWT authentication test endpoint")
    public ResponseEntity<ApiResponse<String>> secure(Authentication authentication) {
        return ResponseEntity.ok(ApiResponse.ok("You accessed a JWT protected API", authentication.getName()));
    }
}
