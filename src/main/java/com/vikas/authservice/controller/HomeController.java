package com.vikas.authservice.controller;

import com.vikas.authservice.dto.ApiResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@Tag(name = "Protected Sample Endpoints", description = "Convenience endpoints for verifying JWT authentication and role enforcement")
public class HomeController {

    @GetMapping("/home")
    @PreAuthorize("hasRole('USER')")
    @Operation(summary = "User access verification endpoint")
    public ResponseEntity<ApiResponse<String>> home(Authentication authentication) {
        return ResponseEntity.ok(ApiResponse.ok("USER ACCESS GRANTED", authentication.getName()));
    }
}
