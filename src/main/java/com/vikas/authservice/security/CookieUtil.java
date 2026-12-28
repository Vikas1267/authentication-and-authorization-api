package com.vikas.authservice.security;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.exception.AuthExceptions.ForbiddenException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Component;

import java.net.URI;
import java.util.Arrays;
import java.util.Optional;

@Component
public class CookieUtil {

    private final AuthProperties authProperties;

    public CookieUtil(AuthProperties authProperties) {
        this.authProperties = authProperties;
    }

    public void setRefreshCookie(HttpServletResponse response, String rawRefreshToken) {
        if (!authProperties.getCookies().isEnabled() || rawRefreshToken == null) {
            return;
        }
        ResponseCookie cookie = ResponseCookie.from(authProperties.getCookies().getRefreshCookieName(), rawRefreshToken)
                .httpOnly(true)
                .secure(authProperties.getCookies().isSecure())
                .sameSite(authProperties.getCookies().getSameSite())
                .path("/")
                .maxAge(authProperties.getJwt().getRefreshTokenExpirationSeconds())
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public void clearRefreshCookie(HttpServletResponse response) {
        if (!authProperties.getCookies().isEnabled()) {
            return;
        }
        ResponseCookie cookie = ResponseCookie.from(authProperties.getCookies().getRefreshCookieName(), "")
                .httpOnly(true)
                .secure(authProperties.getCookies().isSecure())
                .sameSite(authProperties.getCookies().getSameSite())
                .path("/")
                .maxAge(0)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public Optional<String> readRefreshCookie(HttpServletRequest request) {
        if (request.getCookies() == null) {
            return Optional.empty();
        }
        String cookieName = authProperties.getCookies().getRefreshCookieName();
        return Arrays.stream(request.getCookies())
                .filter(c -> cookieName.equals(c.getName()))
                .map(Cookie::getValue)
                .filter(v -> v != null && !v.isBlank())
                .findFirst();
    }

    public void verifyCookieOriginIfBrowser(HttpServletRequest request) {
        String origin = request.getHeader("Origin");
        if (origin != null && !origin.isBlank()) {
            if (!CorsOriginMatcher.isOriginAllowed(authProperties.getCors().getAllowedOrigins(), origin)) {
                throw new ForbiddenException("Origin not permitted for cookie-based request");
            }
            return;
        }
        String referer = request.getHeader("Referer");
        if (referer != null && !referer.isBlank()) {
            try {
                URI uri = URI.create(referer);
                String refererOrigin = uri.getScheme() + "://" + uri.getAuthority();
                if (uri.getScheme() == null || uri.getAuthority() == null
                        || !CorsOriginMatcher.isOriginAllowed(authProperties.getCors().getAllowedOrigins(), refererOrigin)) {
                    throw new ForbiddenException("Referer origin not permitted for cookie-based request");
                }
            } catch (IllegalArgumentException e) {
                throw new ForbiddenException("Invalid Referer header");
            }
        }
    }
}
