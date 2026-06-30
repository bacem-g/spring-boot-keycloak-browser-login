package com.example.currenttime.time;

import java.time.OffsetDateTime;
import java.time.ZoneId;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/time")
public class TimeController {

	@GetMapping("/current")
	public CurrentTimeResponse currentTime() {
		ZoneId zone = ZoneId.systemDefault();
		return new CurrentTimeResponse(OffsetDateTime.now(zone), zone.toString());
	}
}
