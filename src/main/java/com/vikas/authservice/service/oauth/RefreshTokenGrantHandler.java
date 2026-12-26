package com.vikas.authservice.service.oauth;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.security.JwtService;
import com.vikas.authservice.service.RefreshTokenService;
import com.vikas.authservice.service.ServiceClientService;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;

@Component
public class RefreshTokenGrantHandler implements OAuth2GrantHandler {

    private final ServiceClientService serviceClientService;
    private final RefreshTokenService refreshTokenService;
    private final JwtService jwtService;
    private final AuthProperties authProperties;

    public RefreshTokenGrantHandler(
            ServiceClientService serviceClientService,
            RefreshTokenService refreshTokenService,
            JwtService jwtService,
            AuthProperties authProperties
    ) {
        this.serviceClientService = serviceClientService;
        this.refreshTokenService = refreshTokenService;
        this.jwtService = jwtService;
        this.authProperties = authProperties;
    }

    @Override
    public String grantType() {
        return "refresh_token";
    }

    @Override
    public Map<String, Object> handle(OAuthTokenCommand cmd) {
        if (cmd.clientId() != null && cmd.clientSecret() != null) {
            serviceClientService.authenticateConfidentialClient(cmd.clientId(), cmd.clientSecret());
        }
        var rotated = refreshTokenService.rotateRefreshToken(
                cmd.refreshToken(),
                cmd.ipAddress(),
                cmd.userAgent()
        );
        User user = rotated.entity().getUser();
        String newAccessToken = jwtService.generateUserAccessToken(
                user, rotated.entity().getClientId(), null, cmd.audience());

        Map<String, Object> body = new LinkedHashMap<>();
        body.put("access_token", newAccessToken);
        body.put("token_type", "Bearer");
        body.put("expires_in", authProperties.getJwt().getAccessTokenExpirationSeconds());
        body.put("refresh_token", rotated.rawToken());
        return body;
    }
}
