package com.example.currenttime.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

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
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

@ExtendWith(MockitoExtension.class)
class KeycloakClientTest {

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
		when(properties.tokenUrl()).thenReturn("http://localhost:8081/realms/current-time/protocol/openid-connect/token");
		when(properties.usersUrl()).thenReturn("http://localhost:8081/admin/realms/current-time/users");
		when(properties.admin()).thenReturn(admin);
		when(admin.clientId()).thenReturn("current-time-admin");
		when(admin.clientSecret()).thenReturn("admin-secret");
		keycloakClient = new KeycloakClient(properties, objectMapper, httpClient);
	}

	@Test
	void createUserRequestsAdminTokenAndCreatesUserWithProfileFields() throws Exception {
		when(tokenResponse.statusCode()).thenReturn(200);
		when(tokenResponse.body()).thenReturn("{\"access_token\":\"admin-token\"}");
		when(createUserResponse.statusCode()).thenReturn(201);
		when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
				.thenReturn(tokenResponse)
				.thenReturn(createUserResponse);
		when(objectMapper.readValue(eq("{\"access_token\":\"admin-token\"}"), any(TypeReference.class)))
				.thenReturn(Map.of("access_token", "admin-token"));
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
		assertEquals("http://localhost:8081/realms/current-time/protocol/openid-connect/token", requests.get(0).uri().toString());
		assertEquals("POST", requests.get(0).method());
		assertEquals("http://localhost:8081/admin/realms/current-time/users", requests.get(1).uri().toString());
		assertEquals("POST", requests.get(1).method());
		assertTrue(requests.get(1).headers().firstValue("Authorization").orElse("").startsWith("Bearer "));
		assertEquals("Bearer admin-token", requests.get(1).headers().firstValue("Authorization").orElse(""));
		assertEquals("application/json", requests.get(1).headers().firstValue("Content-Type").orElse(""));
		assertFalse(requests.get(0).headers().firstValue("Authorization").isPresent());
	}
}
