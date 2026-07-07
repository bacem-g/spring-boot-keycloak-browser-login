package com.example.currenttime.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.verify;

import java.net.URI;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

	@Mock
	private KeycloakClient keycloakClient;

	@Test
	void signupCreatesUserAndReturnsCreatedResponse() {
		AuthController controller = new AuthController(keycloakClient);
		SignupRequest request = new SignupRequest(
				"user",
				"Password123!",
				"user@example.com",
				"First",
				"Last");

		doNothing().when(keycloakClient).createUser(request);

		ResponseEntity<SignupResponse> response = controller.signup(request);

		assertEquals(201, response.getStatusCode().value());
		assertEquals(URI.create("/api/auth/signup"), response.getHeaders().getLocation());
		assertNotNull(response.getBody());
		assertEquals("User created", response.getBody().message());
		verify(keycloakClient).createUser(request);
	}
}
