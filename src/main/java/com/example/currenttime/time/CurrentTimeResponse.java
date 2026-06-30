package com.example.currenttime.time;

import java.time.OffsetDateTime;

public record CurrentTimeResponse(OffsetDateTime currentDateTime, String zone) {
}
