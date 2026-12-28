package com.vikas.authservice;

import com.vikas.authservice.security.CorsOriginMatcher;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CorsOriginMatcherTest {

    @Test
    void supportsExactAndPatternOriginsWhileRejectingWildcardsAndNull() {
        List<String> configured = Arrays.asList(
                null,
                " ",
                "*",
                "null",
                "http://*",
                "https://*",
                "*://localhost:3000",
                "http://localhost:*",
                "https://*.vercel.app",
                "https://app.example.com"
        );

        assertThat(CorsOriginMatcher.filterSafePatterns(configured))
                .containsExactly("http://localhost:*", "https://*.vercel.app", "https://app.example.com");

        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "http://localhost:3000")).isTrue();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "http://localhost:5173")).isTrue();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "https://frontend-demo.vercel.app")).isTrue();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "https://app.example.com")).isTrue();

        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "null")).isFalse();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "https://localhost:3000")).isFalse();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "https://vercel.app.evil.com")).isFalse();
        assertThat(CorsOriginMatcher.isOriginAllowed(configured, "https://evil.example.com")).isFalse();
    }
}
