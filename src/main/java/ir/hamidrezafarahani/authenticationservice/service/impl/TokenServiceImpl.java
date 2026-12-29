package ir.hamidrezafarahani.authenticationservice.service.impl;

import lombok.RequiredArgsConstructor;

import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.jwt.JwsHeader;

import org.springframework.stereotype.Service;

import ir.hamidrezafarahani.authenticationservice.config.properties.JwtProperties;
import ir.hamidrezafarahani.authenticationservice.security.CustomUserDetails;
import ir.hamidrezafarahani.authenticationservice.service.TokenService;

import java.time.Clock;

@Service
@RequiredArgsConstructor
public class TokenServiceImpl implements TokenService {

    private final JwtEncoder jwtEncoder;
    private final JwtProperties jwtProperties;
    private final Clock clock;

    @Override
    public String generateAccessToken(CustomUserDetails userDetails) {

        var now = clock.instant();

        var expiresAt = now.plusMillis(jwtProperties.accessTokenExpiration());

        var claims = JwtClaimsSet.builder()

                .issuer(jwtProperties.issuer())

                .subject(userDetails.getUsername())

                .issuedAt(now)

                .expiresAt(expiresAt)

                .claim("userId", userDetails.getId())

                .claim("authorities",
                        userDetails.getAuthorities().stream()
                                .map(authority -> authority.getAuthority()).toList())

                .build();

        var header = JwsHeader.with(MacAlgorithm.HS256).type("JWT").build();

        return jwtEncoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }
}
