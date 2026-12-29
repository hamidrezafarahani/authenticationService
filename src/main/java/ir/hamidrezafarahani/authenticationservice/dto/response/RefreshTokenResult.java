package ir.hamidrezafarahani.authenticationservice.dto.response;

import ir.hamidrezafarahani.authenticationservice.entity.User;

public record RefreshTokenResult(User user, String rawToken) {
}
