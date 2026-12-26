package com.vikas.authservice.dto;

public class RefreshRequest {

    private String refreshToken;
    private String audience;

    public String getRefreshToken() { return refreshToken; }
    public void setRefreshToken(String refreshToken) { this.refreshToken = refreshToken; }
    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
}
