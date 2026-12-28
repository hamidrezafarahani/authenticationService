package ir.hamidrezafarahani.authenticationservice.repository;

import org.springframework.data.jpa.repository.JpaRepository;

import ir.hamidrezafarahani.authenticationservice.entity.RefreshToken;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository extends JpaRepository<RefreshToken, UUID> {

    Optional<RefreshToken> findByTokenHash(String tokenHash);

    List<RefreshToken> findAllByUserIdAndRevokedAtIsNull(Long userId);

    List<RefreshToken> findAllByFamilyIdAndRevokedAtIsNull(UUID familyId);
}
