package com.vikas.authservice.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public class OAuthAuthorizeRequest {

    @NotBlank(message = "clientId is required")
    private String clientId;

    @NotBlank(message = "redirectUri is required")
    private String redirectUri;

    @NotBlank(message = "codeChallenge is required (PKCE mandatory)")
    private String codeChallenge;

    @NotBlank(message = "codeChallengeMethod is required")
    @Pattern(regexp = "^S256$", message = "Only S256 PKCE codeChallengeMethod is supported")
    private String codeChallengeMethod = "S256";

    private String scope;
    private String state;
    private String nonce;
    private String audience;

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getRedirectUri() { return redirectUri; }
    public void setRedirectUri(String redirectUri) { this.redirectUri = redirectUri; }
    public String getCodeChallenge() { return codeChallenge; }
    public void setCodeChallenge(String codeChallenge) { this.codeChallenge = codeChallenge; }
    public String getCodeChallengeMethod() { return codeChallengeMethod; }
    public void setCodeChallengeMethod(String codeChallengeMethod) { this.codeChallengeMethod = codeChallengeMethod; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getState() { return state; }
    public void setState(String state) { this.state = state; }
    public String getNonce() { return nonce; }
    public void setNonce(String nonce) { this.nonce = nonce; }
    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
}
