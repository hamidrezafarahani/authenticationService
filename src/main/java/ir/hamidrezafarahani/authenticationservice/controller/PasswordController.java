package ir.hamidrezafarahani.authenticationservice.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import ir.hamidrezafarahani.authenticationservice.dto.request.ChangePasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ForgotPasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ResetPasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.MessageResponse;
import ir.hamidrezafarahani.authenticationservice.service.PasswordService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;

@RestController
@RequestMapping("/api/v1/password")
@RequiredArgsConstructor
public class PasswordController {

    private final PasswordService passwordService;

    @PostMapping("/change")
    public ResponseEntity<Void> changePassword(JwtAuthenticationToken authentication,
            @Valid @RequestBody ChangePasswordRequest request) {

        Long userId = authentication.getToken().getClaim("userId");

        passwordService.changePassword(userId, request);

        return ResponseEntity.noContent().build();
    }

    @PostMapping("/forgot")
    public ResponseEntity<MessageResponse> forgotPassword(
            @Valid @RequestBody ForgotPasswordRequest request) {

        passwordService.forgotPassword(request.email());

        return ResponseEntity.ok(new MessageResponse(
                "If an account exists for this email, a password reset link will be sent."));
    }

    @PostMapping("/reset")
    public ResponseEntity<Void> resetPassword(@Valid @RequestBody ResetPasswordRequest request) {

        passwordService.resetPassword(request);

        return ResponseEntity.noContent().build();
    }
}
