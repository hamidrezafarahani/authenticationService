package ir.hamidrezafarahani.authenticationservice.service.impl;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

import ir.hamidrezafarahani.authenticationservice.service.EmailService;
import lombok.RequiredArgsConstructor;

@Service
@RequiredArgsConstructor
public class EmailServiceImpl implements EmailService {

    private final JavaMailSender mailSender;

    @Value("${app.mail.from}")
    private String from;

    @Override
    public void sendPasswordResetEmail(String email, String resetUrl) {

        var message = new SimpleMailMessage();

        message.setFrom(from);
        message.setTo(email);
        message.setSubject("Password Reset Request");

        message.setText("""
                We received a request to reset your password.

                Use the following link to reset your password:

                %s

                This link expires in 15 minutes.

                If you did not request a password reset, you can ignore this email.
                """.formatted(resetUrl));

        mailSender.send(message);
    }
}
