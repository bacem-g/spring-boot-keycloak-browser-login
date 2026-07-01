package com.example.currenttime.auth;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record SignupRequest(
		@NotBlank String username,
		@NotBlank @Size(min = 4) String password,
		@NotBlank @Email String email,
		@NotBlank String firstName,
		@NotBlank String lastName) {
}
