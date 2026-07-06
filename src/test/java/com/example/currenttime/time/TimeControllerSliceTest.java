package com.example.currenttime.time;

import static org.hamcrest.Matchers.blankOrNullString;
import static org.hamcrest.Matchers.not;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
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
		controllers = TimeController.class,
		excludeAutoConfiguration = {
				JacksonAutoConfiguration.class,
				OAuth2ClientAutoConfiguration.class,
				OAuth2ClientWebSecurityAutoConfiguration.class })
@AutoConfigureMockMvc(addFilters = false)
class TimeControllerSliceTest {

	@Autowired
	private MockMvc mockMvc;

	@Test
	void currentTimeReturnsCurrentTime() throws Exception {
		mockMvc.perform(get("/api/time/current"))
				.andExpect(status().isOk())
				.andExpect(jsonPath("$.currentDateTime", not(blankOrNullString())))
				.andExpect(jsonPath("$.zone", not(blankOrNullString())));
	}

	@Test
	void currentTimeReturnsMethodNotAllowedForPost() throws Exception {
		mockMvc.perform(post("/api/time/current"))
				.andExpect(status().isMethodNotAllowed());
	}

	@SpringBootConfiguration
	@EnableAutoConfiguration(exclude = JacksonAutoConfiguration.class)
	@Import(TimeController.class)
	static class TestApplication {

		@Bean
		JsonMapper jsonMapper() {
			return new JsonMapper();
		}
	}
}
