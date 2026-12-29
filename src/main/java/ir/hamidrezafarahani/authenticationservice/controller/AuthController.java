package ir.hamidrezafarahani.authenticationservice.controller;

import java.time.Duration;
import java.util.Arrays;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import ir.hamidrezafarahani.authenticationservice.config.properties.RefreshTokenProperties;
import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResponse;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidRefreshTokenException;
import ir.hamidrezafarahani.authenticationservice.service.AuthService;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;
    private final RefreshTokenProperties refreshTokenProperties;

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request,
            HttpServletResponse servletResponse) {

        var authResult = authService.register(request);

        setRefreshCookie(servletResponse, authResult.refreshToken());

        return ResponseEntity.status(HttpStatus.CREATED).body(authResult.response());
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request,
            HttpServletResponse servletResponse) {

        var authResult = authService.login(request);

        setRefreshCookie(servletResponse, authResult.refreshToken());

        return ResponseEntity.ok(authResult.response());
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(HttpServletRequest request,
            HttpServletResponse servletResponse) {

        var rawToken = getRefreshToken(request);

        if (rawToken == null) {
            throw new InvalidRefreshTokenException();
        }

        var authResult = authService.refresh(rawToken);

        setRefreshCookie(servletResponse, authResult.refreshToken());

        return ResponseEntity.ok(authResult.response());
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request,
            HttpServletResponse servletResponse) {

        var rawToken = getRefreshToken(request);

        authService.logout(rawToken);

        clearRefreshCookie(servletResponse);

        return ResponseEntity.noContent().build();
    }

    private void setRefreshCookie(HttpServletResponse response, String token) {

        var cookie = ResponseCookie.from(refreshTokenProperties.cookieName(), token).httpOnly(true)
                .secure(refreshTokenProperties.cookieSecure()).path("/api/v1/auth")
                .sameSite(refreshTokenProperties.sameSite())
                .maxAge(Duration.ofMillis(refreshTokenProperties.expiration())).build();

        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    private void clearRefreshCookie(HttpServletResponse response) {

        var cookie = ResponseCookie.from(refreshTokenProperties.cookieName(), "").httpOnly(true)
                .secure(refreshTokenProperties.cookieSecure()).path("/api/v1/auth")
                .sameSite(refreshTokenProperties.sameSite()).maxAge(Duration.ZERO).build();

        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    private String getRefreshToken(HttpServletRequest request) {

        var cookies = request.getCookies();

        if (cookies == null) {
            return null;
        }

        return Arrays.stream(cookies)
                .filter(cookie -> cookie.getName().equals(refreshTokenProperties.cookieName()))
                .map(Cookie::getValue).findFirst().orElse(null);
    }
}