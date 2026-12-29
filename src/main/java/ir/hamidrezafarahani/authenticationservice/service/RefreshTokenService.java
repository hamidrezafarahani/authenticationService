package ir.hamidrezafarahani.authenticationservice.service;

import ir.hamidrezafarahani.authenticationservice.dto.response.RefreshTokenResult;
import ir.hamidrezafarahani.authenticationservice.entity.User;

public interface RefreshTokenService {

    RefreshTokenResult create(User user);

    RefreshTokenResult rotate(String rawToken);

    void revoke(String rawToken);
}
