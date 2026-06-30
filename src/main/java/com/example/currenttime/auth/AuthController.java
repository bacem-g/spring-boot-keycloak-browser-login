package com.example.currenttime.auth;

import java.net.URI;
import java.util.Map;

import jakarta.validation.Valid;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

	private final KeycloakClient keycloakClient;
	private static final Logger log = LoggerFactory.getLogger(KeycloakClient.class);


	public AuthController(KeycloakClient keycloakClient) {
		this.keycloakClient = keycloakClient;
	}

	@PostMapping("/signup")
	public ResponseEntity<SignupResponse> signup(@Valid @RequestBody SignupRequest request) {
		keycloakClient.createUser(request);
		return ResponseEntity
				.created(URI.create("/api/auth/signup"))
				.body(new SignupResponse("User created"));
	}

	@PostMapping("/login")
	public Map<String, Object> login(@Valid @RequestBody LoginRequest request) {
		var response = keycloakClient.login(request);
		log.info("received token={}", response);
		return response;
	}
}
