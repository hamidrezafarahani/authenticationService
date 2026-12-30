package ir.hamidrezafarahani.authenticationservice.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.test.web.servlet.MvcResult;

import ir.hamidrezafarahani.authenticationservice.dto.request.ChangePasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ForgotPasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.RegisterRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ResetPasswordRequest;
import ir.hamidrezafarahani.authenticationservice.support.IntegrationTestSupport;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

class PasswordControllerIntegrationTest extends IntegrationTestSupport {

    @Test
    void shouldChangePasswordSuccessfully() throws Exception {

        String email = uniqueEmail();

        MvcResult registerResult = register(email, "StrongPassword123");

        String accessToken = extractAccessToken(registerResult);

        ChangePasswordRequest request = new ChangePasswordRequest("StrongPassword123",
                "NewStrongPassword123");

        MvcResult result = mockMvc.perform(post("/api/v1/password/change").with(csrf().asHeader())
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + accessToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(request))).andReturn();

        assertEquals(204, result.getResponse().getStatus());

        assertEquals(200, login(email, "NewStrongPassword123").getResponse().getStatus());

        assertEquals(401, login(email, "StrongPassword123").getResponse().getStatus());
    }

    @Test
    void shouldReturnSameMessageForExistingAndUnknownEmail() throws Exception {

        String existingEmail = uniqueEmail();

        register(existingEmail, "StrongPassword123");

        ForgotPasswordRequest existingRequest = new ForgotPasswordRequest(existingEmail);

        ForgotPasswordRequest unknownRequest = new ForgotPasswordRequest(uniqueEmail());

        MvcResult existingResult = mockMvc.perform(post("/api/v1/password/forgot")
                .with(csrf().asHeader()).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(existingRequest))).andReturn();

        MvcResult unknownResult = mockMvc.perform(post("/api/v1/password/forgot")
                .with(csrf().asHeader()).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(unknownRequest))).andReturn();

        assertEquals(200, existingResult.getResponse().getStatus());
        assertEquals(200, unknownResult.getResponse().getStatus());

        assertEquals(existingResult.getResponse().getContentAsString(),
                unknownResult.getResponse().getContentAsString());

        verify(mailSender, times(1)).send(any(SimpleMailMessage.class));
    }

    @Test
    void shouldResetPasswordSuccessfully() throws Exception {

        String email = uniqueEmail();

        register(email, "StrongPassword123");

        mockMvc.perform(post("/api/v1/password/forgot").with(csrf().asHeader())
                .contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(new ForgotPasswordRequest(email))))
                .andExpect(status().isOk());

        ArgumentCaptor<SimpleMailMessage> captor = ArgumentCaptor.forClass(SimpleMailMessage.class);

        verify(mailSender).send(captor.capture());

        String emailBody = captor.getValue().getText();

        Matcher matcher = Pattern.compile("token=([^\\s&]+)").matcher(emailBody);

        assertTrue(matcher.find());

        String rawResetToken = URLDecoder.decode(matcher.group(1), StandardCharsets.UTF_8);

        ResetPasswordRequest resetRequest = new ResetPasswordRequest(rawResetToken,
                "AnotherStrongPassword123");

        MvcResult resetResult = mockMvc.perform(post("/api/v1/password/reset")
                .with(csrf().asHeader()).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(resetRequest))).andReturn();

        assertEquals(204, resetResult.getResponse().getStatus());

        assertEquals(200, login(email, "AnotherStrongPassword123").getResponse().getStatus());

        assertEquals(401, login(email, "StrongPassword123").getResponse().getStatus());

        // A reset token must be single-use.
        MvcResult replayResult = mockMvc.perform(post("/api/v1/password/reset")
                .with(csrf().asHeader()).contentType(MediaType.APPLICATION_JSON)
                .content(objectMapper.writeValueAsString(resetRequest))).andReturn();

        assertEquals(400, replayResult.getResponse().getStatus());
    }

    @Test
    void shouldRejectPostWithoutCsrfToken() throws Exception {

        RegisterRequest request = new RegisterRequest(uniqueEmail(), "StrongPassword123");

        MvcResult result = mockMvc
                .perform(post("/api/v1/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(request)))
                .andReturn();

        assertEquals(403, result.getResponse().getStatus());
    }
}