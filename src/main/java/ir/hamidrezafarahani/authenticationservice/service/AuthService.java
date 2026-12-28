package ir.hamidrezafarahani.authenticationservice.service;

import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResponse;

public interface AuthService {

    AuthResponse register(RegisterRequest request);

    AuthResponse login(LoginRequest request);
}
