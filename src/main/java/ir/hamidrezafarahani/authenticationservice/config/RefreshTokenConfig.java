package ir.hamidrezafarahani.authenticationservice.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Configuration;

import ir.hamidrezafarahani.authenticationservice.config.properties.RefreshTokenProperties;

@Configuration
@EnableConfigurationProperties(RefreshTokenProperties.class)
public class RefreshTokenConfig {

}
