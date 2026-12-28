package ir.hamidrezafarahani.authenticationservice.service;

import ir.hamidrezafarahani.authenticationservice.security.CustomUserDetails;

public interface TokenService {

    String generateAccessToken(CustomUserDetails userDetails);
}
