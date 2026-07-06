package com.example.currenttime.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;

import com.example.currenttime.config.KeycloakProperties;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

@ExtendWith(MockitoExtension.class)
class KeycloakClientTest {

	private static final String TOKEN_URL = "http://localhost:8081/realms/current-time/protocol/openid-connect/token";

	private static final String USERS_URL = "http://localhost:8081/admin/realms/current-time/users";

	@Mock
	private KeycloakProperties properties;

	@Mock
	private KeycloakProperties.Admin admin;

	@Mock
	private ObjectMapper objectMapper;

	@Mock
	private HttpClient httpClient;

	@Mock
	private HttpResponse<String> tokenResponse;

	@Mock
	private HttpResponse<String> createUserResponse;

	private KeycloakClient keycloakClient;

	@BeforeEach
	void setUp() {
		keycloakClient = new KeycloakClient(properties, objectMapper, httpClient);
	}

	@Test
	void createUserRequestsAdminTokenAndCreatesUserWithProfileFields() throws Exception {
		stubSuccessfulAdminToken();
		when(properties.usersUrl()).thenReturn(USERS_URL);
		when(createUserResponse.statusCode()).thenReturn(201);
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenReturn(tokenResponse)
				.thenReturn(createUserResponse);
		when(objectMapper.writeValueAsString(any())).thenAnswer(invocation -> {
			@SuppressWarnings("unchecked")
			Map<String, Object> body = invocation.getArgument(0);

			assertEquals("user", body.get("username"));
			assertEquals(true, body.get("enabled"));
			assertEquals(true, body.get("emailVerified"));
			assertEquals(List.of(), body.get("requiredActions"));
			assertEquals("user@example.com", body.get("email"));
			assertEquals("First", body.get("firstName"));
			assertEquals("Last", body.get("lastName"));

			@SuppressWarnings("unchecked")
			List<Map<String, Object>> credentials = (List<Map<String, Object>>) body.get("credentials");
			Map<String, Object> credential = credentials.get(0);
			assertEquals("password", credential.get("type"));
			assertEquals("Password123!", credential.get("value"));
			assertEquals(false, credential.get("temporary"));

			return "{\"username\":\"user\"}";
		});

		keycloakClient.createUser(new SignupRequest(
				"user",
				"Password123!",
				"user@example.com",
				"First",
				"Last"));

		ArgumentCaptor<HttpRequest> requestCaptor = ArgumentCaptor.forClass(HttpRequest.class);
		verify(httpClient, times(2)).send(requestCaptor.capture(), any(HttpResponse.BodyHandler.class));

		List<HttpRequest> requests = requestCaptor.getAllValues();
		assertEquals(2, requests.size());
		assertEquals(TOKEN_URL, requests.get(0).uri().toString());
		assertEquals("POST", requests.get(0).method());
		assertEquals(USERS_URL, requests.get(1).uri().toString());
		assertEquals("POST", requests.get(1).method());
		assertTrue(requests.get(1).headers().firstValue("Authorization").orElse("").startsWith("Bearer "));
		assertEquals("Bearer admin-token", requests.get(1).headers().firstValue("Authorization").orElse(""));
		assertEquals("application/json", requests.get(1).headers().firstValue("Content-Type").orElse(""));
		assertFalse(requests.get(0).headers().firstValue("Authorization").isPresent());
	}

	@Test
	void createUserThrowsConflictWhenKeycloakReturnsConflict() throws Exception {
		stubSuccessfulAdminToken();
		stubCreateUserRequest();
		when(createUserResponse.statusCode()).thenReturn(409);
		when(createUserResponse.body()).thenReturn("already exists");
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenReturn(tokenResponse)
				.thenReturn(createUserResponse);

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.CONFLICT, ex.getStatusCode());
		assertEquals("Username or email already exists in Keycloak", ex.getReason());
	}

	@Test
	void createUserThrowsBadGatewayWhenKeycloakCreateUserFails() throws Exception {
		stubSuccessfulAdminToken();
		stubCreateUserRequest();
		when(createUserResponse.statusCode()).thenReturn(500);
		when(createUserResponse.body()).thenReturn("server failed");
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenReturn(tokenResponse)
				.thenReturn(createUserResponse);

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
		assertEquals("Could not create user: server failed", ex.getReason());
	}

	@Test
	void createUserThrowsBadGatewayWhenAdminTokenRequestFails() throws Exception {
		stubAdminTokenProperties();
		when(tokenResponse.statusCode()).thenReturn(401);
		when(tokenResponse.body()).thenReturn("invalid_client");
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(tokenResponse);

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
		assertEquals("Could not get Keycloak admin token: invalid_client", ex.getReason());
		verify(httpClient, times(1)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
		verify(objectMapper, never()).writeValueAsString(any());
	}

	@Test
	void createUserThrowsBadGatewayWhenAdminTokenResponseCannotBeParsed() throws Exception {
		stubAdminTokenProperties();
		when(tokenResponse.statusCode()).thenReturn(200);
		when(tokenResponse.body()).thenReturn("not-json");
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(tokenResponse);
		when(objectMapper.readValue(eq("not-json"), any(TypeReference.class))).thenThrow(new RuntimeException("bad json"));

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
		assertEquals("Could not parse Keycloak admin token response", ex.getReason());
	}

	@Test
	void createUserThrowsBadGatewayWhenAdminTokenResponseDoesNotContainAccessToken() throws Exception {
		stubAdminTokenProperties();
		when(tokenResponse.statusCode()).thenReturn(200);
		when(tokenResponse.body()).thenReturn("{}");
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(tokenResponse);
		when(objectMapper.readValue(eq("{}"), any(TypeReference.class))).thenReturn(Map.of());

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
		assertEquals("Keycloak admin token response did not include access_token", ex.getReason());
	}

	@Test
	void createUserThrowsInternalServerErrorWhenSignupRequestCannotBeSerialized() throws Exception {
		stubSuccessfulAdminToken();
		when(properties.usersUrl()).thenReturn(USERS_URL);
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(tokenResponse);
		when(objectMapper.writeValueAsString(any())).thenThrow(new RuntimeException("serialization failed"));

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, ex.getStatusCode());
		assertEquals("Could not create signup request", ex.getReason());
		verify(httpClient, times(1)).send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class));
	}

	@Test
	void createUserThrowsBadGatewayWhenKeycloakCannotBeReached() throws Exception {
		stubAdminTokenProperties();
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenThrow(new IOException("connection refused"));

		ResponseStatusException ex = assertThrows(ResponseStatusException.class,
				() -> keycloakClient.createUser(signupRequest()));

		assertEquals(HttpStatus.BAD_GATEWAY, ex.getStatusCode());
		assertEquals("Could not reach Keycloak", ex.getReason());
	}

	@Test
	void createUserThrowsInternalServerErrorAndInterruptsThreadWhenRequestInterrupted() throws Exception {
		stubAdminTokenProperties();
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenThrow(new InterruptedException("interrupted"));

		try {
			ResponseStatusException ex = assertThrows(ResponseStatusException.class,
					() -> keycloakClient.createUser(signupRequest()));

			assertEquals(HttpStatus.INTERNAL_SERVER_ERROR, ex.getStatusCode());
			assertEquals("Keycloak request interrupted", ex.getReason());
			assertTrue(Thread.currentThread().isInterrupted());
		}
		finally {
			Thread.interrupted();
		}
	}

	private void stubSuccessfulAdminToken() throws Exception {
		stubAdminTokenProperties();
		when(tokenResponse.statusCode()).thenReturn(200);
		when(tokenResponse.body()).thenReturn("{\"access_token\":\"admin-token\"}");
		when(objectMapper.readValue(eq("{\"access_token\":\"admin-token\"}"), any(TypeReference.class)))
				.thenReturn(Map.of("access_token", "admin-token"));
	}

	private void stubAdminTokenProperties() {
		when(properties.tokenUrl()).thenReturn(TOKEN_URL);
		when(properties.admin()).thenReturn(admin);
		when(admin.clientId()).thenReturn("current-time-admin");
		when(admin.clientSecret()).thenReturn("admin-secret");
	}

	private void stubCreateUserRequest() throws Exception {
		when(properties.usersUrl()).thenReturn(USERS_URL);
		when(objectMapper.writeValueAsString(any())).thenReturn("{\"username\":\"user\"}");
	}

	private SignupRequest signupRequest() {
		return new SignupRequest(
				"user",
				"Password123!",
				"user@example.com",
				"First",
				"Last");
	}
}
