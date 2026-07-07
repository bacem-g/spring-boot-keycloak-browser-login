package com.example.currenttime.config;

import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.core.Authentication;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.oauth2.client.oidc.web.logout.OidcClientInitiatedLogoutSuccessHandler;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.security.web.authentication.logout.LogoutSuccessHandler;

@Configuration
public class SecurityConfig {

	private static final Logger log = LoggerFactory.getLogger(SecurityConfig.class);

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http, ClientRegistrationRepository clientRegistrations) throws Exception {
		return http
				.csrf(AbstractHttpConfigurer::disable)
				.authorizeHttpRequests(auth -> auth
						.requestMatchers("/ui", "/home.html", "/signup.html", "/login", "/error").permitAll()
						.requestMatchers("/api/auth/signup").permitAll()
						.requestMatchers("/api/users/current").authenticated()
						.anyRequest().authenticated())
				.oauth2Login(oauth2 -> oauth2
						.defaultSuccessUrl("/ui", true))
				.logout(logout -> logout
						.logoutUrl("/logout")
						.logoutSuccessHandler(oidcLogoutSuccessHandler(clientRegistrations)))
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
			log.warn("Authorization failed for {} {}: principal='{}', authorities={}, reason='{}'",
					request.getMethod(),
					request.getRequestURI(),
					authentication == null ? "anonymous" : authentication.getName(),
					authentication == null ? java.util.List.of() : authentication.getAuthorities(),
					exception.getMessage());
			response.sendError(HttpServletResponse.SC_FORBIDDEN, "Forbidden");
		};
	}
}
