package com.example.currenttime.config;

import static org.springframework.security.config.Customizer.withDefaults;

import java.util.Collection;
import java.util.List;
import java.util.Map;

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
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {

	private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

	private static final String CURRENT_TIME_VIEW_ROLE = "current-time.view.role";

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
		return http
				.csrf(AbstractHttpConfigurer::disable)
				.authorizeHttpRequests(auth -> auth
						.requestMatchers("/api/auth/signup", "/api/auth/login").permitAll()
						.requestMatchers("/api/time/current").hasRole(CURRENT_TIME_VIEW_ROLE)
						.anyRequest().authenticated())
				.oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt
						.jwtAuthenticationConverter(jwtAuthenticationConverter())))
				.exceptionHandling(exceptions -> exceptions
						.authenticationEntryPoint(loggingAuthenticationEntryPoint())
						.accessDeniedHandler(loggingAccessDeniedHandler()))
				.build();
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
		converter.setJwtGrantedAuthoritiesConverter(new KeycloakRealmRoleConverter());
		return converter;
	}

	private static final class KeycloakRealmRoleConverter implements Converter<Jwt, Collection<GrantedAuthority>> {

		@Override
		public Collection<GrantedAuthority> convert(Jwt jwt) {
			Object realmAccess = jwt.getClaim("realm_access");
			if (!(realmAccess instanceof Map<?, ?> realmAccessMap)) {
				return List.of();
			}
			Object roles = realmAccessMap.get("roles");
			if (!(roles instanceof Collection<?> roleNames)) {
				return List.of();
			}
			return roleNames.stream()
					.filter(String.class::isInstance)
					.map(String.class::cast)
					.map(role -> new SimpleGrantedAuthority("ROLE_" + role))
					.map(GrantedAuthority.class::cast)
					.toList();
		}
	}
}
