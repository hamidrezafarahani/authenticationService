package ir.hamidrezafarahani.authenticationservice.service.impl;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Base64;
import java.util.HexFormat;
import java.util.UUID;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import ir.hamidrezafarahani.authenticationservice.config.properties.RefreshTokenProperties;
import ir.hamidrezafarahani.authenticationservice.dto.response.RefreshTokenResult;
import ir.hamidrezafarahani.authenticationservice.entity.RefreshToken;
import ir.hamidrezafarahani.authenticationservice.entity.User;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidRefreshTokenException;
import ir.hamidrezafarahani.authenticationservice.repository.RefreshTokenRepository;
import ir.hamidrezafarahani.authenticationservice.service.RefreshTokenService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class RefreshTokenServiceImpl implements RefreshTokenService {

    private final RefreshTokenRepository refreshTokenRepository;
    private final RefreshTokenProperties properties;
    private final Clock clock;

    private final SecureRandom secureRandom = new SecureRandom();

    @Override
    @Transactional
    public RefreshTokenResult create(User user) {

        var familyId = UUID.randomUUID();

        return createToken(user, familyId);
    }

    private RefreshTokenResult createToken(User user, UUID familyId) {

        var rawToken = generateRawToken();

        var refreshToken = new RefreshToken();

        refreshToken.setTokenHash(hashToken(rawToken));
        refreshToken.setUser(user);
        refreshToken.setFamilyId(familyId);
        refreshToken.setExpiresAt(clock.instant().plusMillis(properties.expiration()));

        refreshTokenRepository.save(refreshToken);

        return new RefreshTokenResult(user, rawToken);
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

    @Override
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public RefreshTokenResult rotate(String rawToken) {

        if (rawToken == null || rawToken.isBlank()) {
            throw new InvalidRefreshTokenException();
        }

        var tokenHash = hashToken(rawToken);

        var currentToken = refreshTokenRepository.findByTokenHashForUpdate(tokenHash)
                .orElseThrow(InvalidRefreshTokenException::new);

        // Reuse detection
        if (currentToken.getRevokedAt() != null) {

            revokeFamily(currentToken.getFamilyId());

            throw new InvalidRefreshTokenException();
        }

        // Expiration check
        if (!currentToken.getExpiresAt().isAfter(clock.instant())) {

            currentToken.setRevokedAt(clock.instant());

            throw new InvalidRefreshTokenException();
        }

        // Revoke current token
        currentToken.setRevokedAt(clock.instant());

        // Create next token in the same family
        return createToken(currentToken.getUser(), currentToken.getFamilyId());
    }

    private void revokeFamily(UUID familyId) {

        var activeTokens = refreshTokenRepository.findAllByFamilyIdAndRevokedAtIsNull(familyId);

        var now = clock.instant();

        for (var token : activeTokens) {
            token.setRevokedAt(now);
        }

        refreshTokenRepository.saveAll(activeTokens);
    }

    @Override
    @Transactional
    public void revoke(String rawToken) {

        if (rawToken == null || rawToken.isBlank()) {
            return;
        }

        var tokenHash = hashToken(rawToken);

        refreshTokenRepository.findByTokenHash(tokenHash).ifPresent(token -> {

            if (token.getRevokedAt() == null) {
                token.setRevokedAt(clock.instant());
            }
        });
    }
}
