package ir.hamidrezafarahani.authenticationservice.service;

import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResult;

public interface AuthService {

    AuthResult register(RegisterRequest request);

    AuthResult login(LoginRequest request);

    AuthResult refresh(String rawRefreshToken);

    void logout(String rawRefreshToken);
}
