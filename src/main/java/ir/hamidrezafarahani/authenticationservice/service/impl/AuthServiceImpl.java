package ir.hamidrezafarahani.authenticationservice.service.impl;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import ir.hamidrezafarahani.authenticationservice.config.JwtProperties;
import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.response.AuthResponse;
import ir.hamidrezafarahani.authenticationservice.entity.User;
import ir.hamidrezafarahani.authenticationservice.enums.RoleName;
import ir.hamidrezafarahani.authenticationservice.repository.RoleRepository;
import ir.hamidrezafarahani.authenticationservice.repository.UserRepository;
import ir.hamidrezafarahani.authenticationservice.security.CustomUserDetails;
import ir.hamidrezafarahani.authenticationservice.service.AuthService;
import ir.hamidrezafarahani.authenticationservice.service.TokenService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
@Transactional
public class AuthServiceImpl implements AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;
    private final JwtProperties jwtProperties;

    @Override
    public AuthResponse register(RegisterRequest request) {

        var email = request.email().trim().toLowerCase();

        if (userRepository.existsByEmailIgnoreCase(email)) {
            throw new IllegalArgumentException("Email is already registered");
        }

        var userRole = roleRepository.findByName(RoleName.USER)
                .orElseThrow(() -> new IllegalStateException("ROLE_USER not found"));

        var user = new User();

        user.setEmail(email);
        user.setPassword(passwordEncoder.encode(request.password()));

        user.getRoles().add(userRole);

        var savedUser = userRepository.save(user);

        var userDetails = new CustomUserDetails(savedUser);

        var accessToken = tokenService.generateAccessToken(userDetails);

        return new AuthResponse(accessToken, "Bearer", jwtProperties.accessTokenExpiration(),
                savedUser.getEmail());
    }

    @Override
    public AuthResponse login(LoginRequest request) {

        var email = request.email().trim().toLowerCase();

        var authentication = authenticationManager
                .authenticate(new UsernamePasswordAuthenticationToken(email, request.password()));

        var userDetails = (CustomUserDetails) authentication.getPrincipal();

        var accessToken = tokenService.generateAccessToken(userDetails);

        return new AuthResponse(accessToken, "Bearer", jwtProperties.accessTokenExpiration(),
                userDetails.getUsername());
    }
}
