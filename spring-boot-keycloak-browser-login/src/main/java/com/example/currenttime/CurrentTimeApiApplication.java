package com.example.currenttime;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class CurrentTimeApiApplication {

	public static void main(String[] args) {
		SpringApplication.run(CurrentTimeApiApplication.class, args);
	}

}
