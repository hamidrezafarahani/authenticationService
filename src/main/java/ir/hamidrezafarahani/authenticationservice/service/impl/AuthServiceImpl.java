package ir.hamidrezafarahani.authenticationservice.service.impl;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import ir.hamidrezafarahani.authenticationservice.config.properties.JwtProperties;
import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResponse;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResult;
import ir.hamidrezafarahani.authenticationservice.entity.User;
import ir.hamidrezafarahani.authenticationservice.enums.RoleName;
import ir.hamidrezafarahani.authenticationservice.exceptions.EmailAlreadyRegisteredException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidRefreshTokenException;
import ir.hamidrezafarahani.authenticationservice.repository.RoleRepository;
import ir.hamidrezafarahani.authenticationservice.repository.UserRepository;
import ir.hamidrezafarahani.authenticationservice.security.CustomUserDetails;
import ir.hamidrezafarahani.authenticationservice.service.AuthService;
import ir.hamidrezafarahani.authenticationservice.service.RefreshTokenService;
import ir.hamidrezafarahani.authenticationservice.service.TokenService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
@Transactional
public class AuthServiceImpl implements AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final RefreshTokenService refreshTokenService;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final JwtProperties jwtProperties;

    @Override
    public AuthResult register(RegisterRequest request) {

        var email = request.email().trim().toLowerCase();

        if (userRepository.existsByEmailIgnoreCase(email)) {
            throw new EmailAlreadyRegisteredException();
        }

        var userRole = roleRepository.findByName(RoleName.USER)
                .orElseThrow(() -> new IllegalStateException("role USER not found"));

        var user = new User();

        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(request.password()));

        user.getRoles().add(userRole);

        var savedUser = userRepository.save(user);

        var userDetails = new CustomUserDetails(savedUser);

        var accessToken = tokenService.generateAccessToken(userDetails);

        var refreshToken = refreshTokenService.create(savedUser).rawToken();

        var authResponse = new AuthResponse(accessToken, "Bearer",
                jwtProperties.accessTokenExpiration(), savedUser.getEmail());

        return new AuthResult(authResponse, refreshToken);
    }

    @Override
    public AuthResult login(LoginRequest request) {

        var email = request.email().trim().toLowerCase();

        var authentication = authenticationManager
                .authenticate(new UsernamePasswordAuthenticationToken(email, request.password()));

        var userDetails = (CustomUserDetails) authentication.getPrincipal();

        var accessToken = tokenService.generateAccessToken(userDetails);

        var refreshToken = refreshTokenService.create(userDetails.getUser()).rawToken();

        var authResponse = new AuthResponse(accessToken, "Bearer",
                jwtProperties.accessTokenExpiration(), userDetails.getUsername());

        return new AuthResult(authResponse, refreshToken);
    }

    @Override
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public AuthResult refresh(String rawRefreshToken) {

        var refreshResult = refreshTokenService.rotate(rawRefreshToken);

        var userDetails = new CustomUserDetails(refreshResult.user());

        if (!userDetails.isEnabled()) {
            refreshTokenService.revoke(refreshResult.rawToken());
            throw new InvalidRefreshTokenException();
        }

        var accessToken = tokenService.generateAccessToken(userDetails);

        var response = new AuthResponse(accessToken, "Bearer",
                jwtProperties.accessTokenExpiration(), userDetails.getUsername());

        return new AuthResult(response, refreshResult.rawToken());
    }

    @Override
    public void logout(String rawRefreshToken) {

        refreshTokenService.revoke(rawRefreshToken);
    }
}
