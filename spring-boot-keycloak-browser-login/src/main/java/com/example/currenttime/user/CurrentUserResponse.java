package com.example.currenttime.user;

import java.util.List;
import java.util.Map;

public record CurrentUserResponse(
		Map<String, Object> details,
		List<String> authorities,
		List<String> scopes,
		List<String> roles,
		Map<String, Object> claims,
		Map<String, Object> userInfo,
		Map<String, Object> accessTokenClaims) {
}
