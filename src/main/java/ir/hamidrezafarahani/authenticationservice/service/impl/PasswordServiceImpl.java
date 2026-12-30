package ir.hamidrezafarahani.authenticationservice.service.impl;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.HexFormat;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriComponentsBuilder;

import ir.hamidrezafarahani.authenticationservice.config.properties.PasswordResetProperties;
import ir.hamidrezafarahani.authenticationservice.dto.request.ChangePasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ResetPasswordRequest;
import ir.hamidrezafarahani.authenticationservice.entity.PasswordResetToken;
import ir.hamidrezafarahani.authenticationservice.exceptions.BusinessException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidCurrentPasswordException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidPasswordResetTokenException;
import ir.hamidrezafarahani.authenticationservice.exceptions.ResourceNotFoundException;
import ir.hamidrezafarahani.authenticationservice.repository.PasswordResetTokenRepository;
import ir.hamidrezafarahani.authenticationservice.repository.RefreshTokenRepository;
import ir.hamidrezafarahani.authenticationservice.repository.UserRepository;
import ir.hamidrezafarahani.authenticationservice.service.EmailService;
import ir.hamidrezafarahani.authenticationservice.service.PasswordService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class PasswordServiceImpl implements PasswordService {

    private final UserRepository userRepository;
    private final PasswordResetTokenRepository passwordResetTokenRepository;
    private final RefreshTokenRepository refreshTokenRepository;

    private final PasswordEncoder passwordEncoder;
    private final PasswordResetProperties resetProperties;
    private final EmailService emailService;
    private final Clock clock;

    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${app.frontend-url}")
    private String frontendUrl;

    @Override
    @Transactional
    public void changePassword(Long userId, ChangePasswordRequest request) {

        var user = userRepository.findById(userId)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {

            throw new InvalidCurrentPasswordException();
        }

        if (passwordEncoder.matches(request.newPassword(), user.getPassword())) {

            throw new BusinessException("New password must be different from current password");
        }

        user.setPassword(passwordEncoder.encode(request.newPassword()));

        revokeAllRefreshTokens(userId);

        invalidatePasswordResetTokens(userId);
    }

    @Override
    @Transactional
    public void forgotPassword(String email) {

        var normalizedEmail = email.trim().toLowerCase();

        var optionalUser = userRepository.findByEmailIgnoreCase(normalizedEmail);

        // Always return the same response, whether the email exists or not.
        if (optionalUser.isEmpty()) {
            return;
        }

        var user = optionalUser.get();

        // Invalidate previous unused reset tokens.
        var previousTokens = passwordResetTokenRepository
                .findAllByUserIdAndUsedAtIsNull(user.getId());

        var now = clock.instant();

        previousTokens.forEach(token -> token.setUsedAt(now));

        // Generate a new reset token.
        var rawToken = generateRawToken();

        var resetToken = new PasswordResetToken();

        resetToken.setTokenHash(hashToken(rawToken));

        resetToken.setUser(user);

        resetToken.setExpiresAt(now.plusMillis(resetProperties.expiration()));

        passwordResetTokenRepository.save(resetToken);

        // Build the frontend reset URL.
        var resetUrl = UriComponentsBuilder.fromUriString(frontendUrl).path("/reset-password")
                .queryParam("token", rawToken).build().encode().toUriString();

        emailService.sendPasswordResetEmail(user.getEmail(), resetUrl);
    }

    @Override
    @Transactional
    public void resetPassword(ResetPasswordRequest request) {

        var tokenHash = hashToken(request.token());

        var resetToken = passwordResetTokenRepository.findByTokenHashForUpdate(tokenHash)
                .orElseThrow(InvalidPasswordResetTokenException::new);

        if (resetToken.getUsedAt() != null) {
            throw new InvalidPasswordResetTokenException();
        }

        if (!resetToken.getExpiresAt().isAfter(clock.instant())) {
            throw new InvalidPasswordResetTokenException();
        }

        var user = resetToken.getUser();

        // Consume the reset token.
        resetToken.setUsedAt(clock.instant());

        // Update the user's password.
        user.setPassword(passwordEncoder.encode(request.newPassword()));

        // Revoke all active refresh tokens.
        revokeAllRefreshTokens(user.getId());

        invalidatePasswordResetTokens(user.getId());
    }

    private void revokeAllRefreshTokens(Long userId) {

        var activeTokens = refreshTokenRepository.findAllByUserIdAndRevokedAtIsNull(userId);

        var now = clock.instant();

        activeTokens.forEach(token -> token.setRevokedAt(now));

        refreshTokenRepository.saveAll(activeTokens);
    }

    private String generateRawToken() {

        var randomBytes = new byte[32];

        secureRandom.nextBytes(randomBytes);

        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }

    private String hashToken(String rawToken) {

        try {

            var digest = MessageDigest.getInstance("SHA-256");

            var hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));

            return HexFormat.of().formatHex(hash);

        } catch (NoSuchAlgorithmException exception) {

            throw new IllegalStateException("SHA-256 algorithm is not available", exception);
        }
    }

    private void invalidatePasswordResetTokens(Long userId) {

        var tokens = passwordResetTokenRepository.findAllByUserIdAndUsedAtIsNull(userId);

        var now = clock.instant();

        tokens.forEach(token -> token.setUsedAt(now));
    }
}
