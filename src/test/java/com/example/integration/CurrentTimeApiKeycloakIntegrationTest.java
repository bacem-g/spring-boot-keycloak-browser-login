package com.example.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.Map;

import com.example.currenttime.auth.AuthController;
import com.example.currenttime.auth.KeycloakClient;
import com.example.currenttime.config.KeycloakProperties;
import com.example.currenttime.config.SecurityConfig;
import com.example.currenttime.time.TimeController;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpStatus;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import tools.jackson.databind.json.JsonMapper;

@Testcontainers
@SpringBootTest(
		classes = CurrentTimeApiKeycloakIntegrationTest.TestApplication.class,
		webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class CurrentTimeApiKeycloakIntegrationTest {

	private static final String REALM = "current-time";
	private static final String API_CLIENT_ID = "current-time-api";
	private static final String API_CLIENT_SECRET = "api-secret";
	private static final String ADMIN_CLIENT_ID = "current-time-admin";
	private static final String ADMIN_CLIENT_SECRET = "admin-secret";

	@Container
	static final KeycloakContainer keycloak = new KeycloakContainer()
			.withRealmImportFile("keycloak/current-time-realm.json");

	@DynamicPropertySource
	static void keycloakProperties(DynamicPropertyRegistry registry) {
		registry.add("app.keycloak.server-url", keycloak::getAuthServerUrl);
		registry.add("app.keycloak.realm", () -> REALM);
		registry.add("app.keycloak.client-id", () -> API_CLIENT_ID);
		registry.add("app.keycloak.client-secret", () -> API_CLIENT_SECRET);
		registry.add("app.keycloak.admin.client-id", () -> ADMIN_CLIENT_ID);
		registry.add("app.keycloak.admin.client-secret", () -> ADMIN_CLIENT_SECRET);
	}

	@LocalServerPort
	private int port;

	private final HttpClient httpClient = HttpClient.newHttpClient();

	private final JsonMapper jsonMapper = new JsonMapper();

	@Test
	void signupThenLoginThenCallCurrentTimeWithRealKeycloakToken() throws Exception {
		String username = "integration-user";
		String password = "Password123!";

		HttpResponse<String> signupResponse = sendJson("/api/auth/signup", Map.of(
						"username", username,
						"password", password,
						"email", "integration-user@example.com",
						"firstName", "Integration",
						"lastName", "User"));

		assertEquals(HttpStatus.CREATED.value(), signupResponse.statusCode());

		HttpResponse<String> loginResponse = sendJson("/api/auth/login", Map.of(
						"username", username,
						"password", password));

		assertEquals(HttpStatus.OK.value(), loginResponse.statusCode());
		Map loginBody = jsonMapper.readValue(loginResponse.body(), Map.class);
		String accessToken = (String) loginBody.get("access_token");
		assertNotNull(accessToken);

		HttpRequest currentTimeRequest = HttpRequest.newBuilder(URI.create(url("/api/time/current")))
				.header("Authorization", "Bearer " + accessToken)
				.GET()
				.build();
		HttpResponse<String> currentTimeResponse = httpClient.send(currentTimeRequest, HttpResponse.BodyHandlers.ofString());

		assertEquals(HttpStatus.OK.value(), currentTimeResponse.statusCode());
		Map currentTimeBody = jsonMapper.readValue(currentTimeResponse.body(), Map.class);
		assertNotNull(currentTimeBody.get("currentDateTime"));
		assertNotNull(currentTimeBody.get("zone"));
	}

	private HttpResponse<String> sendJson(String path, Map<String, Object> body) throws Exception {
		HttpRequest request = HttpRequest.newBuilder(URI.create(url(path)))
				.header("Content-Type", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(jsonMapper.writeValueAsString(body)))
				.build();
		return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
	}

	private String url(String path) {
		return "http://localhost:" + port + path;
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@EnableConfigurationProperties(KeycloakProperties.class)
	@Import({ AuthController.class, KeycloakClient.class, SecurityConfig.class, TimeController.class })
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
