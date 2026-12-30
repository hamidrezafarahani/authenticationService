package ir.hamidrezafarahani.authenticationservice.service;

public interface EmailService {

    void sendPasswordResetEmail(String email, String resetUrl);
}
