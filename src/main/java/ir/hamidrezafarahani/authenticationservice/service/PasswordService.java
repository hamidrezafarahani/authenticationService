package ir.hamidrezafarahani.authenticationservice.service;

import ir.hamidrezafarahani.authenticationservice.dto.request.ChangePasswordRequest;
import ir.hamidrezafarahani.authenticationservice.dto.request.ResetPasswordRequest;

public interface PasswordService {

    void changePassword(Long userId, ChangePasswordRequest request);

    void forgotPassword(String email);

    void resetPassword(ResetPasswordRequest request);
}
