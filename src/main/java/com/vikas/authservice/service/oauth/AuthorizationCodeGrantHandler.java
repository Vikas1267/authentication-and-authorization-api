package com.vikas.authservice.service.oauth;

import com.vikas.authservice.service.ServiceClientService;
import org.springframework.stereotype.Component;

import java.util.Map;

@Component
public class AuthorizationCodeGrantHandler implements OAuth2GrantHandler {

    private final ServiceClientService serviceClientService;

    public AuthorizationCodeGrantHandler(ServiceClientService serviceClientService) {
        this.serviceClientService = serviceClientService;
    }

    @Override
    public String grantType() {
        return "authorization_code";
    }

    @Override
    public Map<String, Object> handle(OAuthTokenCommand cmd) {
        return serviceClientService.exchangeAuthorizationCode(
                cmd.clientId(),
                cmd.clientSecret(),
                cmd.code(),
                cmd.redirectUri(),
                cmd.codeVerifier(),
                cmd.ipAddress(),
                cmd.userAgent()
        );
    }
}
