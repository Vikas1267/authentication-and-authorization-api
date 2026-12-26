package com.vikas.authservice.security;

import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.service.TokenIntrospectionService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.Set;

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {

    private final TokenIntrospectionService tokenIntrospectionService;

    public JwtAuthenticationFilter(TokenIntrospectionService tokenIntrospectionService) {
        this.tokenIntrospectionService = tokenIntrospectionService;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String header = request.getHeader("Authorization");
        if (header == null || !header.startsWith("Bearer ")) {
            filterChain.doFilter(request, response);
            return;
        }

        String token = header.substring(7).trim();
        try {
            JwtService.ParsedAccessToken parsed = tokenIntrospectionService.validateLiveAccessToken(token);

            Set<GrantedAuthority> authorities = new LinkedHashSet<>();
            for (String role : parsed.roles()) {
                authorities.add(new SimpleGrantedAuthority(role));
            }
            for (String permission : parsed.permissions()) {
                authorities.add(new SimpleGrantedAuthority(permission));
            }
            for (String scope : parsed.scopes()) {
                authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
            }

            String principal = parsed.username() != null && !parsed.username().isBlank()
                    ? parsed.username()
                    : parsed.subject();

            UsernamePasswordAuthenticationToken authentication =
                    new UsernamePasswordAuthenticationToken(principal, token, authorities);
            authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));

            SecurityContextHolder.getContext().setAuthentication(authentication);
        } catch (InvalidTokenException ex) {
            SecurityContextHolder.clearContext();
            request.setAttribute(RestAuthenticationEntryPoint.JWT_ERROR_ATTRIBUTE, ex.getMessage());
        }

        filterChain.doFilter(request, response);
    }
}
