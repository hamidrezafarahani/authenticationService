package ir.hamidrezafarahani.authenticationservice.support;

import jakarta.servlet.http.Cookie;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import ir.hamidrezafarahani.authenticationservice.dto.request.LoginRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.repository.RefreshTokenRepository;
import ir.hamidrezafarahani.authenticationservice.repository.UserRepository;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
public abstract class IntegrationTestSupport {

    @Autowired
    protected MockMvc mockMvc;

    @Autowired
    protected ObjectMapper objectMapper;

    @Autowired
    protected UserRepository userRepository;

    @Autowired
    protected RefreshTokenRepository refreshTokenRepository;

    @MockitoBean
    protected JavaMailSender mailSender;

    protected String uniqueEmail() {
        return "user-" + UUID.randomUUID() + "@example.com";
    }

    protected MvcResult register(String email, String password) throws Exception {

        RegisterRequest request = new RegisterRequest(email, password);

        return mockMvc.perform(post("/api/v1/auth/register").with(csrf().asHeader())
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request))).andReturn();
    }

    protected MvcResult login(String email, String password) throws Exception {

        LoginRequest request = new LoginRequest(email, password);

        return mockMvc.perform(post("/api/v1/auth/login").with(csrf().asHeader())
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request))).andReturn();
    }

    protected String extractCookie(MvcResult result, String cookieName) {

        Cookie cookie = result.getResponse().getCookie(cookieName);

        assertNotNull(cookie, "Expected cookie was not returned");

        return cookie.getValue();
    }

    protected String extractAccessToken(MvcResult result) throws Exception {

        JsonNode json = objectMapper.readTree(result.getResponse().getContentAsString());

        return json.get("accessToken").asString();
    }
}