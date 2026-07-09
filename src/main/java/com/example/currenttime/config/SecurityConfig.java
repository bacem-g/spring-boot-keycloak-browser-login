package com.example.currenttime.config;

import java.util.Collection;
import java.util.Map;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.TreeMap;

import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.Authentication;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClient;
import org.springframework.security.oauth2.client.OAuth2AuthorizedClientService;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import tools.jackson.databind.json.JsonMapper;

@Configuration
public class SecurityConfig {

	private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);
	private static final JsonMapper jsonMapper = new JsonMapper();

	@Bean
	SecurityFilterChain securityFilterChain(
			HttpSecurity http,
			ClientRegistrationRepository clientRegistrations,
			ObjectProvider<OAuth2AuthorizedClientService> authorizedClientService) throws Exception {
		return http
				.csrf(AbstractHttpConfigurer::disable)
				.authorizeHttpRequests(auth -> auth
						.requestMatchers("/ui", "/home.html", "/signup.html", "/login", "/error", "/forbidden.html").permitAll()
						.requestMatchers("/api/auth/signup").permitAll()
						.requestMatchers("/admin.html").access((authentication, context) ->
								new AuthorizationDecision(hasAdminRole(authentication.get(), authorizedClientService.getIfAvailable())))
						.requestMatchers("/api/users/current").authenticated()
						.anyRequest().authenticated())
				.oauth2Login(oauth2 -> oauth2
						.successHandler(loggingAuthenticationSuccessHandler()))
				.logout(logout -> logout
						.logoutUrl("/logout")
						.logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrations)))
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint(loggingAuthenticationEntryPoint())
						.accessDeniedHandler(loggingAccessDeniedHandler()))
				.build();
	}

	private boolean hasAdminRole(Authentication authentication, OAuth2AuthorizedClientService authorizedClientService) {
		if (authentication == null || authorizedClientService == null) {
			return false;
		}
		if (authentication.getAuthorities().stream()
				.anyMatch(authority -> "ROLE_admin".equals(authority.getAuthority()))) {
			return true;
		}
		if (!(authentication instanceof OAuth2AuthenticationToken oauth2)) {
			return false;
		}

		OAuth2AuthorizedClient authorizedClient = authorizedClientService.loadAuthorizedClient(
				oauth2.getAuthorizedClientRegistrationId(),
				oauth2.getName());
		if (authorizedClient == null || authorizedClient.getAccessToken() == null) {
			return false;
		}
		return hasRole(accessTokenClaims(authorizedClient), "admin");
	}

	@SuppressWarnings("unchecked")
	private Map<String, Object> accessTokenClaims(OAuth2AuthorizedClient authorizedClient) {
		String[] jwtParts = authorizedClient.getAccessToken().getTokenValue().split("\\.");
		if (jwtParts.length < 2) {
			return Map.of();
		}

		try {
			String payload = new String(Base64.getUrlDecoder().decode(jwtParts[1]), StandardCharsets.UTF_8);
			return jsonMapper.readValue(payload, Map.class);
		}
		catch (Exception ex) {
			log.warn("Could not parse OAuth2 access token claims for admin authorization", ex);
			return Map.of();
		}
	}

	private boolean hasRole(Map<String, Object> claims, String expectedRole) {
		return hasRole(claims.get("realm_access"), expectedRole)
				|| hasRole(claims.get("resource_access"), expectedRole);
	}

	private boolean hasRole(Object value, String expectedRole) {
		if (value instanceof Map<?, ?> map) {
			Object directRoles = map.get("roles");
			if (directRoles instanceof Collection<?> roles
					&& roles.stream().map(String::valueOf).anyMatch(expectedRole::equals)) {
				return true;
			}
			return map.values().stream().anyMatch(nested -> hasRole(nested, expectedRole));
		}
		if (value instanceof Collection<?> roles) {
			return roles.stream().map(String::valueOf).anyMatch(expectedRole::equals);
		}
		return false;
	}

	private AuthenticationSuccessHandler loggingAuthenticationSuccessHandler() {
		SavedRequestAwareAuthenticationSuccessHandler delegate = new SavedRequestAwareAuthenticationSuccessHandler();
		delegate.setDefaultTargetUrl("/ui");
		delegate.setAlwaysUseDefaultTargetUrl(true);

		return (request, response, authentication) -> {
			log.info("OAuth2 login succeeded for principal='{}', authorities={}",
					authentication.getName(), authentication.getAuthorities());

			if (authentication.getPrincipal() instanceof OidcUser oidcUser) {
				log.info("OIDC ID token claims from Keycloak: {}", new TreeMap<>(oidcUser.getIdToken().getClaims()));
				if (oidcUser.getUserInfo() != null) {
					log.info("OIDC UserInfo claims from Keycloak: {}", new TreeMap<>(oidcUser.getUserInfo().getClaims()));
				}
			}
			else {
				log.info("OAuth2 principal details from Keycloak: {}", authentication.getPrincipal());
			}

			delegate.onAuthenticationSuccess(request, response, authentication);
		};
	}

	private LogoutSuccessHandler oidcLogoutSuccessHandler(ClientRegistrationRepository clientRegistrations) {
		OidcClientInitiatedLogoutSuccessHandler handler =
				new OidcClientInitiatedLogoutSuccessHandler(clientRegistrations);
		handler.setPostLogoutRedirectUri("{baseUrl}/ui");
		return (request, response, authentication) -> {
			if (authentication != null && authentication.getPrincipal() instanceof OidcUser) {
				handler.onLogoutSuccess(request, response, authentication);
				return;
			}
			response.sendRedirect(request.getContextPath() + "/ui");
		};
	}

	private AuthenticationEntryPoint loggingAuthenticationEntryPoint() {
		return (request, response, exception) -> {
			log.warn("Authentication failed for {} {}: {}", request.getMethod(), request.getRequestURI(),
					exception.getMessage());
			response.sendError(HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized");
		};
	}

	private AccessDeniedHandler loggingAccessDeniedHandler() {
		return (request, response, exception) -> {
			Authentication authentication = (Authentication) request.getUserPrincipal();
			log.warn("Authorization failed for {} {}: principal='{}', authorities={}, reason='{}'",
					request.getMethod(),
					request.getRequestURI(),
					authentication == null ? "anonymous" : authentication.getName(),
					authentication == null ? java.util.List.of() : authentication.getAuthorities(),
					exception.getMessage());

			if (acceptsHtml(request)) {
				response.setStatus(HttpServletResponse.SC_FORBIDDEN);
				request.getRequestDispatcher("/forbidden.html").forward(request, response);
				return;
			}

			response.sendError(HttpServletResponse.SC_FORBIDDEN, "Forbidden");
		};
	}

	private boolean acceptsHtml(jakarta.servlet.http.HttpServletRequest request) {
		String acceptHeader = request.getHeader("Accept");
		return acceptHeader != null && acceptHeader.contains("text/html");
	}
}
