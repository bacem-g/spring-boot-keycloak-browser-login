package com.example.currenttime.user;

import java.lang.reflect.Array;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.time.temporal.TemporalAccessor;
import java.util.Base64;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import tools.jackson.databind.json.JsonMapper;

@RestController
@RequestMapping("/api/users")
public class CurrentUserController {

	private final OAuth2AuthorizedClientService authorizedClientService;
	private final JsonMapper jsonMapper;

	public CurrentUserController(
			ObjectProvider<OAuth2AuthorizedClientService> authorizedClientService,
			JsonMapper jsonMapper) {
		this.authorizedClientService = authorizedClientService.getIfAvailable();
		this.jsonMapper = jsonMapper;
	}

	@GetMapping("/current")
	public CurrentUserResponse currentUser(Authentication authentication) {
		Map<String, Object> details = new LinkedHashMap<>();
		details.put("principalName", authentication.getName());
		details.put("authenticated", authentication.isAuthenticated());
		details.put("authenticationType", authentication.getClass().getName());

		Map<String, Object> claims = Map.of();
		Map<String, Object> userInfo = Map.of();
		if (authentication.getPrincipal() instanceof OidcUser oidcUser) {
			claims = sanitizeMap(oidcUser.getClaims());
			userInfo = oidcUser.getUserInfo() == null ? Map.of() : sanitizeMap(oidcUser.getUserInfo().getClaims());
			addUserAttributes(details, oidcUser.getClaims());
		}
		else if (authentication.getPrincipal() instanceof OAuth2User oauth2User) {
			userInfo = sanitizeMap(oauth2User.getAttributes());
			addUserAttributes(details, oauth2User.getAttributes());
		}
		else {
			details.put("principal", String.valueOf(authentication.getPrincipal()));
		}

		List<String> authorities = authentication.getAuthorities().stream()
				.map(GrantedAuthority::getAuthority)
				.sorted()
				.toList();
		Map<String, Object> accessTokenClaims = accessTokenClaims(authentication);

		return new CurrentUserResponse(
				sanitizeMap(details),
				authorities,
				extractScopes(authorities),
				extractRoles(authorities, claims, accessTokenClaims),
				claims,
				userInfo,
				accessTokenClaims);
	}

	private void addUserAttributes(Map<String, Object> details, Map<String, Object> attributes) {
		putIfPresent(details, "subject", attributes.get("sub"));
		putIfPresent(details, "name", attributes.get("name"));
		putIfPresent(details, "givenName", attributes.get("given_name"));
		putIfPresent(details, "familyName", attributes.get("family_name"));
		putIfPresent(details, "preferredUsername", attributes.get("preferred_username"));
		putIfPresent(details, "email", attributes.get("email"));
		putIfPresent(details, "emailVerified", attributes.get("email_verified"));
	}

	private void putIfPresent(Map<String, Object> target, String key, Object value) {
		if (value != null) {
			target.put(key, value);
		}
	}

	private List<String> extractScopes(List<String> authorities) {
		return authorities.stream()
				.filter(authority -> authority.startsWith("SCOPE_"))
				.map(authority -> authority.substring("SCOPE_".length()))
				.sorted()
				.toList();
	}

	private List<String> extractRoles(
			List<String> authorities,
			Map<String, Object> claims,
			Map<String, Object> accessTokenClaims) {
		Set<String> roles = new LinkedHashSet<>();
		for (String authority : authorities) {
			if (authority.startsWith("ROLE_")) {
				roles.add(authority.substring("ROLE_".length()));
			}
		}

		addClaimRoles(roles, claims.get("realm_access"));
		addClaimRoles(roles, claims.get("resource_access"));
		addClaimRoles(roles, accessTokenClaims.get("realm_access"));
		addClaimRoles(roles, accessTokenClaims.get("resource_access"));
		return roles.stream().sorted().toList();
	}

	@SuppressWarnings("unchecked")
	private Map<String, Object> accessTokenClaims(Authentication authentication) {
		if (authorizedClientService == null || !(authentication instanceof OAuth2AuthenticationToken oauth2)) {
			return Map.of();
		}

		OAuth2AuthorizedClient authorizedClient = authorizedClientService.loadAuthorizedClient(
				oauth2.getAuthorizedClientRegistrationId(),
				oauth2.getName());
		if (authorizedClient == null || authorizedClient.getAccessToken() == null) {
			return Map.of();
		}

		String[] jwtParts = authorizedClient.getAccessToken().getTokenValue().split("\\.");
		if (jwtParts.length < 2) {
			return Map.of();
		}

		try {
			String payload = new String(Base64.getUrlDecoder().decode(jwtParts[1]), StandardCharsets.UTF_8);
			return sanitizeMap(jsonMapper.readValue(payload, Map.class));
		}
		catch (RuntimeException ex) {
			return Map.of();
		}
	}

	private void addClaimRoles(Set<String> roles, Object value) {
		if (value instanceof Map<?, ?> map) {
			Object directRoles = map.get("roles");
			if (directRoles instanceof Collection<?> collection) {
				collection.forEach(role -> roles.add(String.valueOf(role)));
			}
			map.values().forEach(nested -> addClaimRoles(roles, nested));
		}
		else if (value instanceof Collection<?> collection) {
			collection.forEach(role -> roles.add(String.valueOf(role)));
		}
	}

	private Map<String, Object> sanitizeMap(Map<String, Object> source) {
		Map<String, Object> result = new TreeMap<>();
		source.forEach((key, value) -> result.put(key, sanitize(value)));
		return result;
	}

	private Object sanitize(Object value) {
		if (value == null || value instanceof String || value instanceof Number || value instanceof Boolean) {
			return value;
		}
		if (value instanceof TemporalAccessor || value instanceof URI || value instanceof URL) {
			return value.toString();
		}
		if (value instanceof Map<?, ?> map) {
			Map<String, Object> result = new TreeMap<>();
			map.forEach((key, nestedValue) -> result.put(String.valueOf(key), sanitize(nestedValue)));
			return result;
		}
		if (value instanceof Collection<?> collection) {
			return collection.stream()
					.map(this::sanitize)
					.sorted(Comparator.comparing(String::valueOf))
					.toList();
		}
		if (value.getClass().isArray()) {
			int length = Array.getLength(value);
			List<Object> result = new java.util.ArrayList<>(length);
			for (int i = 0; i < length; i++) {
				result.add(sanitize(Array.get(value, i)));
			}
			return result;
		}
		return value.toString();
	}
}
