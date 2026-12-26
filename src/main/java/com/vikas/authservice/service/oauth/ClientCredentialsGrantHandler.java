package com.vikas.authservice.service.oauth;

import com.vikas.authservice.service.ServiceClientService;
import org.springframework.stereotype.Component;

import java.util.Map;

@Component
public class ClientCredentialsGrantHandler implements OAuth2GrantHandler {

    private final ServiceClientService serviceClientService;

    public ClientCredentialsGrantHandler(ServiceClientService serviceClientService) {
        this.serviceClientService = serviceClientService;
    }

    @Override
    public String grantType() {
        return "client_credentials";
    }

    @Override
    public Map<String, Object> handle(OAuthTokenCommand cmd) {
        return serviceClientService.issueClientCredentialsToken(
                cmd.clientId(),
                cmd.clientSecret(),
                cmd.scope(),
                cmd.audience(),
                cmd.ipAddress(),
                cmd.userAgent()
        );
    }
}
