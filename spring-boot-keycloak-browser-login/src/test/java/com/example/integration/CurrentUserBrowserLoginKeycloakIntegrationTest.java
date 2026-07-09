package com.example.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.example.currenttime.auth.AuthController;
import com.example.currenttime.auth.KeycloakClient;
import com.example.currenttime.config.KeycloakProperties;
import com.example.currenttime.config.SecurityConfig;
import com.example.currenttime.ui.UiController;
import com.example.currenttime.user.CurrentUserController;
import dasniko.testcontainers.keycloak.KeycloakContainer;
import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.test.context.SpringBootTest;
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
		classes = CurrentUserBrowserLoginKeycloakIntegrationTest.TestApplication.class,
		webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
class CurrentUserBrowserLoginKeycloakIntegrationTest {

	private static final String REALM = "current-time";
	private static final String API_CLIENT_ID = "current-time-api";
	private static final String API_CLIENT_SECRET = "api-secret";
	private static final String ADMIN_CLIENT_ID = "current-time-admin";
	private static final String ADMIN_CLIENT_SECRET = "admin-secret";
	private static final String BASE_URL = "http://localhost:8080";
	private static final Pattern FORM_ACTION = Pattern.compile("<form[^>]+action=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);

	@Container
	static final KeycloakContainer keycloak = new KeycloakContainer()
			.withRealmImportFile("keycloak/current-time-realm.json");

	@DynamicPropertySource
	static void keycloakProperties(DynamicPropertyRegistry registry) {
		registry.add("app.keycloak.server-url", keycloak::getAuthServerUrl);
		registry.add("app.keycloak.realm", () -> REALM);
		registry.add("spring.security.oauth2.client.registration.keycloak.client-id", () -> API_CLIENT_ID);
		registry.add("spring.security.oauth2.client.registration.keycloak.client-secret", () -> API_CLIENT_SECRET);
		registry.add("app.keycloak.admin.client-id", () -> ADMIN_CLIENT_ID);
		registry.add("app.keycloak.admin.client-secret", () -> ADMIN_CLIENT_SECRET);
	}

	private final JsonMapper jsonMapper = new JsonMapper();

	@Test
	void signupThenBrowserLoginThenCallCurrentUserThenLogout() throws Exception {
		TestBrowser browser = new TestBrowser();

		String username = "browser-user";
		String password = "Password123!";

		BrowserResponse signupResponse = browser.postJson(BASE_URL + "/api/auth/signup", Map.of(
				"username", username,
				"password", password,
				"email", "browser-user@example.com",
				"firstName", "Browser",
				"lastName", "User"));
		assertEquals(HttpStatus.CREATED.value(), signupResponse.statusCode());

		BrowserResponse loginPageResponse = browser.get(BASE_URL + "/oauth2/authorization/keycloak");
		assertEquals(HttpStatus.OK.value(), loginPageResponse.statusCode());
		assertTrue(loginPageResponse.uri().toString().contains("/realms/current-time/"));

		BrowserResponse loginResponse = browser.postForm(loginFormAction(loginPageResponse.body()), Map.of(
				"username", username,
				"password", password));
		assertEquals(HttpStatus.OK.value(), loginResponse.statusCode());
		assertEquals(BASE_URL + "/ui", loginResponse.uri().toString());

		BrowserResponse currentUserResponse = browser.get(BASE_URL + "/api/users/current");
		assertEquals(HttpStatus.OK.value(), currentUserResponse.statusCode());
		Map currentUserBody = jsonMapper.readValue(currentUserResponse.body(), Map.class);
		assertNotNull(currentUserBody.get("details"));
		assertNotNull(currentUserBody.get("authorities"));
		List<?> authorities = (List<?>) currentUserBody.get("authorities");
		assertTrue(authorities.contains("OIDC_USER"));
		assertNotNull(currentUserBody.get("roles"));
		List<?> roles = (List<?>) currentUserBody.get("roles");
		assertFalse(roles.stream().map(String::valueOf).anyMatch(role -> role.startsWith("SCOPE_")));
		assertNotNull(currentUserBody.get("scopes"));
		assertNotNull(currentUserBody.get("claims"));

		BrowserResponse logoutResponse = browser.postForm(BASE_URL + "/logout", Map.of());
		assertEquals(HttpStatus.OK.value(), logoutResponse.statusCode());
		assertEquals(BASE_URL + "/ui", logoutResponse.uri().toString());

		BrowserResponse afterLogoutResponse = browser.get(BASE_URL + "/api/users/current");
		assertEquals(HttpStatus.UNAUTHORIZED.value(), afterLogoutResponse.statusCode());
	}

	private String loginFormAction(String html) {
		Matcher matcher = FORM_ACTION.matcher(html);
		assertTrue(matcher.find(), "Could not find Keycloak login form action");
		return htmlDecode(matcher.group(1));
	}

	private static String formEncode(Map<String, String> form) {
		Map<String, String> ordered = new LinkedHashMap<>(form);
		StringBuilder result = new StringBuilder();
		ordered.forEach((key, value) -> {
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

	private static String htmlDecode(String value) {
		return value
				.replace("&amp;", "&")
				.replace("&quot;", "\"")
				.replace("&#39;", "'")
				.replace("&lt;", "<")
				.replace("&gt;", ">");
	}

	private final class TestBrowser {

		private final HttpClient client = HttpClient.newBuilder()
				.followRedirects(HttpClient.Redirect.NEVER)
				.build();

		private final Map<String, String> cookies = new LinkedHashMap<>();

		private BrowserResponse get(String url) throws Exception {
			return send(HttpRequest.newBuilder(URI.create(url)).GET());
		}

		private BrowserResponse postJson(String url, Map<String, Object> body) throws Exception {
			return send(HttpRequest.newBuilder(URI.create(url))
					.header("Content-Type", "application/json")
					.POST(HttpRequest.BodyPublishers.ofString(jsonMapper.writeValueAsString(body))));
		}

		private BrowserResponse postForm(String url, Map<String, String> form) throws Exception {
			return send(HttpRequest.newBuilder(URI.create(url))
					.header("Content-Type", "application/x-www-form-urlencoded")
					.POST(HttpRequest.BodyPublishers.ofString(formEncode(form))));
		}

		private BrowserResponse send(HttpRequest.Builder requestBuilder) throws Exception {
			HttpRequest request = withCookies(requestBuilder).build();

			for (int redirects = 0; redirects < 10; redirects++) {
				HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
				storeCookies(response.headers().allValues("Set-Cookie"));

				if (!isRedirect(response.statusCode())) {
					return new BrowserResponse(response.statusCode(), response.uri(), response.body());
				}

				String location = response.headers().firstValue("Location")
						.orElseThrow(() -> new AssertionError("Redirect response did not include Location"));
				URI nextUri = response.uri().resolve(location);
				request = withCookies(HttpRequest.newBuilder(nextUri).GET()).build();
			}

			throw new AssertionError("Too many redirects");
		}

		private HttpRequest.Builder withCookies(HttpRequest.Builder requestBuilder) {
			if (!cookies.isEmpty()) {
				requestBuilder.header("Cookie", cookieHeader());
			}
			return requestBuilder;
		}

		private void storeCookies(List<String> setCookieHeaders) {
			for (String setCookieHeader : setCookieHeaders) {
				String cookie = setCookieHeader.split(";", 2)[0];
				int equals = cookie.indexOf('=');
				if (equals > 0) {
					cookies.put(cookie.substring(0, equals), cookie.substring(equals + 1));
				}
			}
		}

		private String cookieHeader() {
			StringBuilder result = new StringBuilder();
			cookies.forEach((name, value) -> {
				if (!result.isEmpty()) {
					result.append("; ");
				}
				result.append(name).append('=').append(value);
			});
			return result.toString();
		}

		private boolean isRedirect(int statusCode) {
			return statusCode >= 300 && statusCode < 400;
		}
	}

	private record BrowserResponse(int statusCode, URI uri, String body) {
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@EnableConfigurationProperties(KeycloakProperties.class)
	@Import({ AuthController.class, KeycloakClient.class, SecurityConfig.class, CurrentUserController.class, UiController.class })
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
