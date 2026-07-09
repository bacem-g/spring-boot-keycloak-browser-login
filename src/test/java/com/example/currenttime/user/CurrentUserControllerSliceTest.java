package com.example.currenttime.user;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.blankOrNullString;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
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
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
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

	@MockitoBean
	private OAuth2AuthorizedClientService authorizedClientService;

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
	void currentUserReturnsClientRolesFromAccessToken() throws Exception {
		when(authorizedClientService.loadAuthorizedClient("keycloak", "ldap-user-id"))
				.thenReturn(authorizedClient("""
						{
						  "resource_access": {
						    "current-time-api": {
						      "roles": ["admin"]
						    }
						  }
						}
						"""));

		mockMvc.perform(get("/api/users/current")
						.principal(oidcOAuth2Authentication()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.roles", hasItem("admin")));
	}

	@Test
	void currentUserReturnsOAuth2UserAttributesFromKeycloakUserInfo() throws Exception {
		mockMvc.perform(get("/api/users/current")
						.principal(oauth2Authentication()))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.details.subject").value("ldap-user-id"))
				.andExpect(jsonPath("$.details.preferredUsername").value("einstein"))
				.andExpect(jsonPath("$.details.email").value("einstein@ldap.forumsys.com"))
				.andExpect(jsonPath("$.userInfo.preferred_username").value("einstein"))
				.andExpect(jsonPath("$.authorities", containsInAnyOrder(
						"OAUTH2_USER", "SCOPE_email", "SCOPE_openid", "SCOPE_profile")))
				.andExpect(jsonPath("$.scopes", containsInAnyOrder("email", "openid", "profile")))
				.andExpect(jsonPath("$.roles").isEmpty());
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

	private Authentication oidcOAuth2Authentication() {
		Map<String, Object> claims = Map.of(
				"sub", "ldap-user-id",
				"preferred_username", "einstein");

		OidcIdToken idToken = new OidcIdToken(
				"id-token",
				Instant.now().minusSeconds(60),
				Instant.now().plusSeconds(600),
				claims);
		DefaultOidcUser user = new DefaultOidcUser(List.of(new SimpleGrantedAuthority("OIDC_USER")), idToken);
		return new OAuth2AuthenticationToken(user, user.getAuthorities(), "keycloak");
	}

	private OAuth2AuthorizedClient authorizedClient(String accessTokenPayload) {
		OAuth2AccessToken accessToken = new OAuth2AccessToken(
				OAuth2AccessToken.TokenType.BEARER,
				jwt(accessTokenPayload),
				Instant.now().minusSeconds(60),
				Instant.now().plusSeconds(600));
		return new OAuth2AuthorizedClient(clientRegistration(), "ldap-user-id", accessToken);
	}

	private ClientRegistration clientRegistration() {
		return ClientRegistration.withRegistrationId("keycloak")
				.clientId("current-time-api")
				.authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
				.redirectUri("http://localhost:8080/login/oauth2/code/keycloak")
				.authorizationUri("http://localhost:8081/realms/current-time/protocol/openid-connect/auth")
				.tokenUri("http://localhost:8081/realms/current-time/protocol/openid-connect/token")
				.build();
	}

	private String jwt(String payload) {
		Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
		return encoder.encodeToString("{}".getBytes(StandardCharsets.UTF_8))
				+ "."
				+ encoder.encodeToString(payload.getBytes(StandardCharsets.UTF_8))
				+ ".signature";
	}

	private Authentication oauth2Authentication() {
		Map<String, Object> attributes = Map.of(
				"sub", "ldap-user-id",
				"preferred_username", "einstein",
				"email", "einstein@ldap.forumsys.com",
				"email_verified", false,
				"name", "Albert Einstein Einstein",
				"given_name", "Albert Einstein",
				"family_name", "Einstein");

		DefaultOAuth2User user = new DefaultOAuth2User(List.of(
				new SimpleGrantedAuthority("OAUTH2_USER"),
				new SimpleGrantedAuthority("SCOPE_email"),
				new SimpleGrantedAuthority("SCOPE_openid"),
				new SimpleGrantedAuthority("SCOPE_profile")), attributes, "sub");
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
