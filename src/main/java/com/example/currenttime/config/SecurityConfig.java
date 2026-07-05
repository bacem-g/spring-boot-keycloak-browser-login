package com.example.currenttime.config;

import static org.springframework.security.config.Customizer.withDefaults;

import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.Authentication;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtDecoders;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;

@Configuration
public class SecurityConfig {

	private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

	private static final String CURRENT_TIME_VIEW_ROLE = "current-time.view.role";

	private final KeycloakProperties keycloakProperties;

	public SecurityConfig(KeycloakProperties keycloakProperties) {
		this.keycloakProperties = keycloakProperties;
	}

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http, ClientRegistrationRepository clientRegistrations) throws Exception {
		return http
				.csrf(AbstractHttpConfigurer::disable)
				.authorizeHttpRequests(auth -> auth
						.requestMatchers("/ui", "/home.html", "/signup.html", "/login", "/error").permitAll()
						.requestMatchers("/api/auth/signup", "/api/auth/login").permitAll()
						.requestMatchers("/api/time/current").hasRole(CURRENT_TIME_VIEW_ROLE)
						.anyRequest().authenticated())
				.oauth2Login(oauth2 -> oauth2
						.defaultSuccessUrl("/ui", true)
						.userInfoEndpoint(userInfo -> userInfo
								.oidcUserService(oidcUserService())))
				.logout(logout -> logout
						.logoutUrl("/logout")
						.logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrations)))
				.oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt
						.jwtAuthenticationConverter(jwtAuthenticationConverter())))
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint(loggingAuthenticationEntryPoint())
						.accessDeniedHandler(loggingAccessDeniedHandler()))
				.build();
	}

	private LogoutSuccessHandler oidcLogoutSuccessHandler(ClientRegistrationRepository clientRegistrations) {
		OidcClientInitiatedLogoutSuccessHandler handler =
				new OidcClientInitiatedLogoutSuccessHandler(clientRegistrations);
		handler.setPostLogoutRedirectUri("{baseUrl}/ui");
		return handler;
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
			log.warn("Authorization failed for {} {}: principal='{}', authorities={}, requiredRole='{}', reason='{}'",
					request.getMethod(),
					request.getRequestURI(),
					principalName(authentication),
					authentication == null ? List.of() : authentication.getAuthorities(),
					CURRENT_TIME_VIEW_ROLE,
					exception.getMessage());
			response.sendError(HttpServletResponse.SC_FORBIDDEN, "Forbidden");
		};
	}

	private static String principalName(Authentication authentication) {
		return authentication == null ? "anonymous" : authentication.getName();
	}

	private JwtAuthenticationConverter jwtAuthenticationConverter() {
		JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
		converter.setJwtGrantedAuthoritiesConverter(new KeycloakRoleConverter(keycloakProperties.clientId()));
		return converter;
	}

	private OidcUserService oidcUserService() {
		OidcUserService delegate = new OidcUserService();
		KeycloakRoleConverter roleConverter = new KeycloakRoleConverter(keycloakProperties.clientId());
		JwtDecoder accessTokenDecoder = JwtDecoders.fromIssuerLocation(keycloakProperties.realmUrl());
		return new OidcUserService() {
			@Override
			public OidcUser loadUser(OidcUserRequest userRequest) {
				OidcUser oidcUser = delegate.loadUser(userRequest);
				Map<String, Object> claims = new HashMap<>(oidcUser.getClaims());

				Set<GrantedAuthority> authorities = new java.util.LinkedHashSet<>(oidcUser.getAuthorities());
				authorities.addAll(roleConverter.convert(claims));
				authorities.addAll(extractAccessTokenAuthorities(userRequest, accessTokenDecoder, roleConverter));
				return new DefaultOidcUser(authorities, oidcUser.getIdToken(), oidcUser.getUserInfo(), "preferred_username");
			}
		};
	}

	private static Collection<GrantedAuthority> extractAccessTokenAuthorities(
			OidcUserRequest userRequest,
			JwtDecoder accessTokenDecoder,
			KeycloakRoleConverter roleConverter) {

		try {
			Jwt accessToken = accessTokenDecoder.decode(userRequest.getAccessToken().getTokenValue());
			return roleConverter.convert(accessToken);
		}
		catch (JwtException ex) {
			log.warn("Could not map Keycloak roles from browser login access token: {}", ex.getMessage());
			return List.of();
		}
	}

	private static final class KeycloakRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

		private final String clientId;

		private KeycloakRoleConverter(String clientId) {
			this.clientId = clientId;
		}

		@Override
		public Collection<GrantedAuthority> convert(Jwt jwt) {
			return convert(jwt.getClaims());
		}

		private Collection<GrantedAuthority> convert(Map<String, Object> claims) {
			List<String> roleNames = new ArrayList<>();
			roleNames.addAll(extractRoles(claims.get("realm_access")));
			roleNames.addAll(extractClientRoles(claims));

			return roleNames.stream()
					.distinct()
					.map(role -> new SimpleGrantedAuthority("ROLE_" + role))
					.map(GrantedAuthority.class::cast)
					.toList();
		}

		private Collection<String> extractClientRoles(Map<String, Object> claims) {
			Object resourceAccess = claims.get("resource_access");
			if (!(resourceAccess instanceof Map<?, ?> resourceAccessMap)) {
				return List.of();
			}
			return extractRoles(resourceAccessMap.get(clientId));
		}

		private Collection<String> extractRoles(Object accessClaim) {
			if (!(accessClaim instanceof Map<?, ?> accessMap)) {
				return List.of();
			}
			Object roles = accessMap.get("roles");
			if (!(roles instanceof Collection<?> roleNames)) {
				return List.of();
			}
			return roleNames.stream()
					.filter(String.class::isInstance)
					.map(String.class::cast)
					.toList();
		}
	}
}
