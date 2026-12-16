package com.safesocial.backend;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication
@ConfigurationPropertiesScan
public class SafesocialBackendApplication {

	public static void main(String[] args) {
		SpringApplication.run(SafesocialBackendApplication.class, args);
	}

}
