package com.vikas.authservice.dto;

import java.util.List;

public class AuthorizeCheckRequest {

    private String token;
    private List<String> requiredRoles;
    private List<String> requiredPermissions;
    private List<String> requiredScopes;
    private String audience;
    private boolean requireAllRoles = false;
    private boolean requireAllPermissions = true;

    public String getToken() { return token; }
    public void setToken(String token) { this.token = token; }
    public List<String> getRequiredRoles() { return requiredRoles; }
    public void setRequiredRoles(List<String> requiredRoles) { this.requiredRoles = requiredRoles; }
    public List<String> getRequiredPermissions() { return requiredPermissions; }
    public void setRequiredPermissions(List<String> requiredPermissions) { this.requiredPermissions = requiredPermissions; }
    public List<String> getRequiredScopes() { return requiredScopes; }
    public void setRequiredScopes(List<String> requiredScopes) { this.requiredScopes = requiredScopes; }
    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
    public boolean isRequireAllRoles() { return requireAllRoles; }
    public void setRequireAllRoles(boolean requireAllRoles) { this.requireAllRoles = requireAllRoles; }
    public boolean isRequireAllPermissions() { return requireAllPermissions; }
    public void setRequireAllPermissions(boolean requireAllPermissions) { this.requireAllPermissions = requireAllPermissions; }
}
