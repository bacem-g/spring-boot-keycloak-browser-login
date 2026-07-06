package com.example.currenttime.auth;

import static org.hamcrest.Matchers.is;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.Test;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;
import tools.jackson.databind.json.JsonMapper;

@WebMvcTest(
		controllers = AuthController.class,
		excludeAutoConfiguration = {
				JacksonAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class,
				OAuth2ClientWebSecurityAutoConfiguration.class })
@AutoConfigureMockMvc(addFilters = false)
class AuthControllerSliceTest {

	@Autowired
	private MockMvc mockMvc;

	@MockitoBean
	private KeycloakClient keycloakClient;

	@Test
	void signupReturnsCreatedWhenRequestIsValid() throws Exception {
		mockMvc.perform(post("/api/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "username": "user",
								  "password": "Password123!",
								  "email": "user@example.com",
								  "firstName": "First",
								  "lastName": "Last"
								}
								"""))
				.andExpect(status().isCreated())
				.andExpect(header().string(HttpHeaders.LOCATION, "/api/auth/signup"))
				.andExpect(jsonPath("$.message", is("User created")));

		verify(keycloakClient).createUser(new SignupRequest(
				"user",
				"Password123!",
				"user@example.com",
				"First",
				"Last"));
	}

	@Test
	void signupReturnsBadRequestWhenRequiredFieldsAreMissing() throws Exception {
		mockMvc.perform(post("/api/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "username": "",
								  "password": "123",
								  "email": "not-an-email",
								  "firstName": "",
								  "lastName": ""
								}
								"""))
				.andExpect(status().isBadRequest());

		verifyNoInteractions(keycloakClient);
	}

	@Test
	void signupReturnsUnsupportedMediaTypeWhenBodyIsNotJson() throws Exception {
		mockMvc.perform(post("/api/auth/signup")
						.contentType(MediaType.TEXT_PLAIN)
						.content("not json"))
				.andExpect(status().isUnsupportedMediaType());

		verifyNoInteractions(keycloakClient);
	}

	@Test
	void signupPropagatesConflictWhenKeycloakReportsDuplicateUser() throws Exception {
		SignupRequest request = new SignupRequest(
				"user",
				"Password123!",
				"user@example.com",
				"First",
				"Last");
		doThrow(new ResponseStatusException(HttpStatus.CONFLICT, "Username or email already exists in Keycloak"))
				.when(keycloakClient).createUser(request);

		mockMvc.perform(post("/api/auth/signup")
						.contentType(MediaType.APPLICATION_JSON)
						.content("""
								{
								  "username": "user",
								  "password": "Password123!",
								  "email": "user@example.com",
								  "firstName": "First",
								  "lastName": "Last"
								}
								"""))
				.andExpect(status().isConflict());
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@Import(AuthController.class)
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
