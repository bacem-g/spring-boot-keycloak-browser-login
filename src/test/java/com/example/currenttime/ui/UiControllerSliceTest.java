package com.example.currenttime.ui;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.forwardedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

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
import org.springframework.test.web.servlet.MockMvc;
import tools.jackson.databind.json.JsonMapper;

@WebMvcTest(
		controllers = UiController.class,
		excludeAutoConfiguration = {
				JacksonAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class,
				OAuth2ClientWebSecurityAutoConfiguration.class })
@AutoConfigureMockMvc(addFilters = false)
class UiControllerSliceTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	void uiForwardsToHomePage() throws Exception {
		mockMvc.perform(get("/ui"))
				.andExpect(status().isOk())
				.andExpect(forwardedUrl("/home.html"));
	}

	@Test
	void uiReturnsMethodNotAllowedForPost() throws Exception {
		mockMvc.perform(post("/ui"))
				.andExpect(status().isMethodNotAllowed());
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@Import(UiController.class)
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
