package com.vikas.authservice.service.oauth;

import java.util.Map;

/**
 * Handler for a single OAuth 2.0 token endpoint grant_type.
 */
public interface OAuth2GrantHandler {

    record OAuthTokenCommand(
            String clientId,
            String clientSecret,
            String code,
            String redirectUri,
            String codeVerifier,
            String refreshToken,
            String scope,
            String audience,
            String subjectToken,
            String subjectTokenType,
            String ipAddress,
            String userAgent
    ) {}

    String grantType();

    Map<String, Object> handle(OAuthTokenCommand command);
}
