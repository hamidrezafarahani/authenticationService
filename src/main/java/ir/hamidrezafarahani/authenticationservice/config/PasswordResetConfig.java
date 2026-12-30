package ir.hamidrezafarahani.authenticationservice.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import ir.hamidrezafarahani.authenticationservice.config.properties.PasswordResetProperties;

@Configuration
@EnableConfigurationProperties(PasswordResetProperties.class)
public class PasswordResetConfig {
}
