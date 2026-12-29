package ir.hamidrezafarahani.authenticationservice.config.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "app.security.refresh-token")
public record RefreshTokenProperties(long expiration, String cookieName, boolean cookieSecure,
                String sameSite) {
}
