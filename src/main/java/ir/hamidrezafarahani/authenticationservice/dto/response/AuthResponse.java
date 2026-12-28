package ir.hamidrezafarahani.authenticationservice.dto.response;

public record AuthResponse(String accessToken, String tokenType, long expiresIn, String email) {
}
