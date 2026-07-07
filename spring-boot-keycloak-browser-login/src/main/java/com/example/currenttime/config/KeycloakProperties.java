package com.example.currenttime.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app.keycloak")
public record KeycloakProperties(
		String serverUrl,
		String realm,
		String clientId,
		String clientSecret,
		Admin admin) {

	public String realmUrl() {
		return stripTrailingSlash(serverUrl) + "/realms/" + realm;
	}

	public String tokenUrl() {
		return realmUrl() + "/protocol/openid-connect/token";
	}

	public String usersUrl() {
		return stripTrailingSlash(serverUrl) + "/admin/realms/" + realm + "/users";
	}

	private static String stripTrailingSlash(String value) {
		if (value == null || value.isBlank()) {
			return "";
		}
		return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
	}

	public record Admin(String clientId, String clientSecret) {
	}
}
