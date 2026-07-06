package com.example.currenttime.user;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.blankOrNullString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.SpringBootConfiguration;
import org.springframework.boot.autoconfigure.EnableAutoConfiguration;
import org.springframework.boot.jackson.autoconfigure.JacksonAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.OAuth2ClientAutoConfiguration;
import org.springframework.boot.security.oauth2.client.autoconfigure.servlet.OAuth2ClientWebSecurityAutoConfiguration;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.json.JsonMapper;

@WebMvcTest(
		controllers = CurrentUserController.class,
		excludeAutoConfiguration = {
				JacksonAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class,
				OAuth2ClientWebSecurityAutoConfiguration.class })
@AutoConfigureMockMvc(addFilters = false)
class CurrentUserControllerSliceTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	void currentUserReturnsOidcUserDetailsClaimsAndRoles() throws Exception {
		mockMvc.perform(get("/api/users/current")
						.principal(oidcAuthentication()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.details.principalName", not(blankOrNullString())))
				.andExpect(jsonPath("$.details.subject").value("ldap-user-id"))
				.andExpect(jsonPath("$.details.preferredUsername").value("einstein"))
				.andExpect(jsonPath("$.details.email").value("einstein@example.com"))
				.andExpect(jsonPath("$.claims.preferred_username").value("einstein"))
				.andExpect(jsonPath("$.authorities", containsInAnyOrder("ROLE_LOCAL", "SCOPE_openid")))
				.andExpect(jsonPath("$.scopes", containsInAnyOrder("openid")))
				.andExpect(jsonPath("$.roles", hasItem("LOCAL")))
				.andExpect(jsonPath("$.roles", hasItem("reader")))
				.andExpect(jsonPath("$.roles", hasItem("scientist")))
				.andExpect(jsonPath("$.roles", hasItem("user")));
	}

	@Test
	void currentUserReturnsMethodNotAllowedForPost() throws Exception {
		mockMvc.perform(post("/api/users/current"))
				.andExpect(status().isMethodNotAllowed());
	}

	private Authentication oidcAuthentication() {
		Map<String, Object> claims = Map.of(
				"sub", "ldap-user-id",
				"preferred_username", "einstein",
				"email", "einstein@example.com",
				"given_name", "Albert",
				"family_name", "Einstein",
				"realm_access", Map.of("roles", List.of("scientist", "user")),
				"resource_access", Map.of("current-time-api", Map.of("roles", List.of("reader"))));

		OidcIdToken idToken = new OidcIdToken(
				"id-token",
				Instant.now().minusSeconds(60),
				Instant.now().plusSeconds(600),
				claims);
		DefaultOidcUser user = new DefaultOidcUser(List.of(
				new SimpleGrantedAuthority("ROLE_LOCAL"),
				new SimpleGrantedAuthority("SCOPE_openid")), idToken);
		TestingAuthenticationToken authentication = new TestingAuthenticationToken(user, null, user.getAuthorities());
		authentication.setAuthenticated(true);
		return authentication;
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@Import(CurrentUserController.class)
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
