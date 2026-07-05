package com.example.currenttime.auth;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.example.currenttime.config.KeycloakProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

@Component
public class KeycloakClient {

	private static final Logger log = LoggerFactory.getLogger(KeycloakClient.class);

	private static final TypeReference<Map<String, Object>> MAP_TYPE = new TypeReference<>() {
	};

	private final KeycloakProperties properties;
	private final ObjectMapper objectMapper;
	private final HttpClient httpClient;

	@Autowired
	public KeycloakClient(KeycloakProperties properties, ObjectMapper objectMapper) {
		this(properties, objectMapper, HttpClient.newHttpClient());
	}

	KeycloakClient(KeycloakProperties properties, ObjectMapper objectMapper, HttpClient httpClient) {
		this.properties = properties;
		this.objectMapper = objectMapper;
		this.httpClient = httpClient;
	}

	public void createUser(SignupRequest request) {
		String token = getAdminAccessToken();
		Map<String, Object> body = new LinkedHashMap<>();
		body.put("username", request.username());
		body.put("enabled", true);
		body.put("emailVerified", true);
		body.put("requiredActions", List.of());
		body.put("email", blankToNull(request.email()));
		body.put("firstName", blankToNull(request.firstName()));
		body.put("lastName", blankToNull(request.lastName()));
		body.put("credentials", List.of(Map.of(
				"type", "password",
				"value", request.password(),
				"temporary", false)));

		HttpRequest httpRequest;
		try {
			httpRequest = HttpRequest.newBuilder(URI.create(properties.usersUrl()))
					.header("Authorization", "Bearer " + token)
					.header("Content-Type", "application/json")
					.POST(HttpRequest.BodyPublishers.ofString(objectMapper.writeValueAsString(body)))
					.build();
		}
		catch (RuntimeException ex) {
			log.error("Could not serialize Keycloak signup request for username {}", request.username(), ex);
			throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not create signup request", ex);
		}

		HttpResponse<String> response = send(httpRequest);
		if (response.statusCode() == 201) {
			return;
		}
		if (response.statusCode() == 409) {
			log.warn("Keycloak signup conflict for username '{}', email '{}'. status={}, body={}",
					request.username(), request.email(), response.statusCode(), response.body());
			throw new ResponseStatusException(HttpStatus.CONFLICT, "Username or email already exists in Keycloak");
		}
		throw keycloakFailure("Could not create user", response);
	}

	public Map<String, Object> login(LoginRequest request) {
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "password");
		form.put("client_id", properties.clientId());
		addIfPresent(form, "client_secret", properties.clientSecret());
		form.put("username", request.username());
		form.put("password", request.password());

		log.info("Attempting Keycloak login for username '{}' using client '{}'", request.username(), properties.clientId());

		HttpRequest httpRequest;
		try {
			httpRequest = HttpRequest.newBuilder(URI.create(properties.tokenUrl()))
					.header("Content-Type", "application/x-www-form-urlencoded")
					.POST(HttpRequest.BodyPublishers.ofString(formEncode(form)))
					.build();
		}
		catch (RuntimeException ex) {
			log.error("Could not build Keycloak login request for username '{}' and client '{}'", request.username(), properties.clientId(), ex);
			throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not create login request", ex);
		}

		HttpResponse<String> response;
		try {
			response = send(httpRequest);
			log.debug("Keycloak login response for username '{}': status={}, body={}", request.username(), response.statusCode(), response.body());
		}
		catch (ResponseStatusException ex) {
			log.error("Keycloak login request failed for username '{}' and client '{}'", request.username(), properties.clientId(), ex);
			throw ex;
		}
		catch (RuntimeException ex) {
			log.error("Unexpected error during Keycloak login for username '{}' and client '{}'", request.username(), properties.clientId(), ex);
			throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Unexpected login error", ex);
		}

		if (response.statusCode() == 200) {
			try {
				return objectMapper.readValue(response.body(), MAP_TYPE);
			}
			catch (RuntimeException ex) {
				log.error("Could not parse Keycloak login token response for username '{}'. status={}, body={}", request.username(), response.statusCode(), response.body(), ex);
				throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Could not parse Keycloak token response", ex);
			}
		}
		if (response.statusCode() == 400 || response.statusCode() == 401) {
			log.warn("Keycloak rejected login for username '{}'. status={}, body={}", request.username(), response.statusCode(), response.body());
			throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid username or password");
		}
		log.error("Keycloak login failed for username '{}'. status={}, body={}", request.username(), response.statusCode(), response.body());
		throw keycloakFailure("Could not login", response);
	}

	private String getAdminAccessToken() {
		Map<String, String> form = new LinkedHashMap<>();
		form.put("grant_type", "client_credentials");
		form.put("client_id", properties.admin().clientId());
		form.put("client_secret", properties.admin().clientSecret());


		HttpRequest request = HttpRequest.newBuilder(URI.create(properties.tokenUrl()))
				.header("Content-Type", "application/x-www-form-urlencoded")
				.POST(HttpRequest.BodyPublishers.ofString(formEncode(form)))
				.build();

		HttpResponse<String> response = send(request);
		if (response.statusCode() != 200) {
			throw keycloakFailure("Could not get Keycloak admin token", response);
		}

		try {
			Object accessToken = objectMapper.readValue(response.body(), MAP_TYPE).get("access_token");
			if (accessToken instanceof String token && !token.isBlank()) {
				return token;
			}
		}
		catch (RuntimeException ex) {
			log.error("Could not parse Keycloak admin token response. status={}, body={}", response.statusCode(), response.body(), ex);
			throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Could not parse Keycloak admin token response", ex);
		}
		log.error("Keycloak admin token response did not include access_token. status={}, body={}", response.statusCode(), response.body());
		throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Keycloak admin token response did not include access_token");
	}

	private HttpResponse<String> send(HttpRequest request) {
		try {
			return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
		}
		catch (IOException ex) {
			log.error("Could not reach Keycloak at {}", request.uri(), ex);
			throw new ResponseStatusException(HttpStatus.BAD_GATEWAY, "Could not reach Keycloak", ex);
		}
		catch (InterruptedException ex) {
			Thread.currentThread().interrupt();
			log.error("Keycloak request interrupted for {}", request.uri(), ex);
			throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Keycloak request interrupted", ex);
		}
	}

	private ResponseStatusException keycloakFailure(String message, HttpResponse<String> response) {
		String detail = response.body() == null || response.body().isBlank()
				? message
				: message + ": " + response.body();
		log.error("{}: status={}, body={}", message, response.statusCode(), response.body());
		return new ResponseStatusException(HttpStatus.BAD_GATEWAY, detail);
	}

	private static void addIfPresent(Map<String, String> form, String key, String value) {
		if (value != null && !value.isBlank()) {
			form.put(key, value);
		}
	}

	private static String formEncode(Map<String, String> form) {
		StringBuilder result = new StringBuilder();
		form.forEach((key, value) -> {
			if (!result.isEmpty()) {
				result.append('&');
			}
			result.append(encode(key)).append('=').append(encode(value));
		});
		return result.toString();
	}

	private static String encode(String value) {
		return URLEncoder.encode(value, StandardCharsets.UTF_8);
	}

	private static String blankToNull(String value) {
		return value == null || value.isBlank() ? null : value;
	}
}
