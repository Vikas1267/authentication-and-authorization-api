package com.vikas.authservice.service.oauth;

import com.vikas.authservice.exception.AuthExceptions.BadRequestException;
import org.springframework.stereotype.Service;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class OAuth2TokenService {

    private final Map<String, OAuth2GrantHandler> handlersByGrant = new HashMap<>();

    public OAuth2TokenService(List<OAuth2GrantHandler> handlers) {
        for (OAuth2GrantHandler handler : handlers) {
            handlersByGrant.put(handler.grantType(), handler);
        }
    }

    public Map<String, Object> processTokenRequest(String grantType, OAuth2GrantHandler.OAuthTokenCommand command) {
        OAuth2GrantHandler handler = handlersByGrant.get(grantType);
        if (handler == null) {
            throw new BadRequestException(
                    "UNSUPPORTED_GRANT_TYPE",
                    "Supported grant_types: " + handlersByGrant.keySet()
            );
        }
        return handler.handle(command);
    }
}
