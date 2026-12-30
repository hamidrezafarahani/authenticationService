package ir.hamidrezafarahani.authenticationservice.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.entity.User;
import ir.hamidrezafarahani.authenticationservice.enums.RoleName;
import ir.hamidrezafarahani.authenticationservice.support.IntegrationTestSupport;
import jakarta.servlet.http.Cookie;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

class AuthControllerIntegrationTest extends IntegrationTestSupport {

    @Test
    void shouldRegisterUserSuccessfully() throws Exception {

        String email = uniqueEmail();

        MvcResult result = register(email, "StrongPassword123");

        assertEquals(201, result.getResponse().getStatus());

        assertNotNull(result.getResponse().getCookie("refresh_token"));

        assertNotNull(extractAccessToken(result));

        User user = userRepository.findByEmailIgnoreCase(email).orElseThrow();

        assertNotEquals("StrongPassword123", user.getPassword());

        assertTrue(user.getRoles().stream().anyMatch(role -> role.getName() == RoleName.USER));

        assertFalse(user.getRoles().stream().anyMatch(role -> role.getName() == RoleName.ADMIN));
    }

    @Test
    void shouldRejectDuplicateEmail() throws Exception {

        String email = uniqueEmail();

        register(email, "StrongPassword123");

        MvcResult result = register(email, "AnotherPassword123");

        assertEquals(409, result.getResponse().getStatus());
    }

    @Test
    void shouldRejectInvalidRegistrationData() throws Exception {

        RegisterRequest request = new RegisterRequest("invalid-email", "123");

        MvcResult result = mockMvc.perform(post("/api/v1/auth/register").with(csrf().asHeader())
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request))).andReturn();

        assertEquals(400, result.getResponse().getStatus());
    }

    @Test
    void shouldLoginSuccessfully() throws Exception {

        String email = uniqueEmail();

        register(email, "StrongPassword123");

        MvcResult result = login(email, "StrongPassword123");

        assertEquals(200, result.getResponse().getStatus());

        assertNotNull(extractAccessToken(result));

        assertNotNull(result.getResponse().getCookie("refresh_token"));
    }

    @Test
    void shouldRejectWrongPassword() throws Exception {

        String email = uniqueEmail();

        register(email, "StrongPassword123");

        MvcResult result = login(email, "WrongPassword123");

        assertEquals(401, result.getResponse().getStatus());
    }

    @Test
    void shouldRotateRefreshTokenSuccessfully() throws Exception {

        String email = uniqueEmail();

        MvcResult loginResult = register(email, "StrongPassword123");

        String oldRefreshToken = extractCookie(loginResult, "refresh_token");

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                .with(csrf().asHeader()).cookie(new Cookie("refresh_token", oldRefreshToken)))
                .andReturn();

        assertEquals(200, refreshResult.getResponse().getStatus());

        String newRefreshToken = extractCookie(refreshResult, "refresh_token");

        assertNotEquals(oldRefreshToken, newRefreshToken);

        assertNotNull(extractAccessToken(refreshResult));
    }

    @Test
    void shouldRevokeTokenFamilyAfterRefreshTokenReuse() throws Exception {

        String email = uniqueEmail();

        MvcResult loginResult = register(email, "StrongPassword123");

        String oldRefreshToken = extractCookie(loginResult, "refresh_token");

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                .with(csrf().asHeader()).cookie(new Cookie("refresh_token", oldRefreshToken)))
                .andReturn();

        String newRefreshToken = extractCookie(refreshResult, "refresh_token");

        // Reuse the old token.
        MvcResult replayResult = mockMvc.perform(post("/api/v1/auth/refresh")
                .with(csrf().asHeader()).cookie(new Cookie("refresh_token", oldRefreshToken)))
                .andReturn();

        assertEquals(401, replayResult.getResponse().getStatus());

        // The new token must also be revoked.
        MvcResult secondRefreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                .with(csrf().asHeader()).cookie(new Cookie("refresh_token", newRefreshToken)))
                .andReturn();

        assertEquals(401, secondRefreshResult.getResponse().getStatus());
    }

    @Test
    void shouldLogoutSuccessfully() throws Exception {

        String email = uniqueEmail();

        MvcResult loginResult = register(email, "StrongPassword123");

        String refreshToken = extractCookie(loginResult, "refresh_token");

        MvcResult logoutResult = mockMvc.perform(post("/api/v1/auth/logout").with(csrf().asHeader())
                .cookie(new Cookie("refresh_token", refreshToken))).andReturn();

        assertEquals(204, logoutResult.getResponse().getStatus());

        MvcResult refreshResult = mockMvc.perform(post("/api/v1/auth/refresh")
                .with(csrf().asHeader()).cookie(new Cookie("refresh_token", refreshToken)))
                .andReturn();

        assertEquals(401, refreshResult.getResponse().getStatus());
    }
}