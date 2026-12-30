package ir.hamidrezafarahani.authenticationservice.exceptions.handler;

import java.net.URI;
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.Map;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import ir.hamidrezafarahani.authenticationservice.enums.ErrorCode;
import ir.hamidrezafarahani.authenticationservice.exceptions.BusinessException;
import ir.hamidrezafarahani.authenticationservice.exceptions.EmailAlreadyRegisteredException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidCurrentPasswordException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidPasswordResetTokenException;
import ir.hamidrezafarahani.authenticationservice.exceptions.InvalidRefreshTokenException;
import ir.hamidrezafarahani.authenticationservice.exceptions.ResourceNotFoundException;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;

@RestControllerAdvice
@RequiredArgsConstructor
public class GlobalExceptionHandler {

    private final Clock clock;

    @ExceptionHandler(EmailAlreadyRegisteredException.class)
    public ResponseEntity<ProblemDetail> handleEmailAlreadyRegistered(
            EmailAlreadyRegisteredException exception, HttpServletRequest request) {

        return buildProblem(HttpStatus.CONFLICT, "Email already registered", exception.getMessage(),
                ErrorCode.EMAIL_ALREADY_REGISTERED, request);
    }

    @ExceptionHandler(InvalidRefreshTokenException.class)
    public ResponseEntity<ProblemDetail> handleInvalidRefreshToken(
            InvalidRefreshTokenException exception, HttpServletRequest request) {

        return buildProblem(HttpStatus.UNAUTHORIZED, "Unauthorized", exception.getMessage(),
                ErrorCode.INVALID_REFRESH_TOKEN, request);
    }

    @ExceptionHandler(ResourceNotFoundException.class)
    public ResponseEntity<ProblemDetail> handleNotFound(ResourceNotFoundException exception,
            HttpServletRequest request) {

        return buildProblem(HttpStatus.NOT_FOUND, "Resource not found", exception.getMessage(),
                ErrorCode.RESOURCE_NOT_FOUND, request);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ProblemDetail> handleValidation(MethodArgumentNotValidException exception,
            HttpServletRequest request) {

        var problem = createProblem(HttpStatus.BAD_REQUEST, "Validation failed",
                "One or more fields are invalid", ErrorCode.VALIDATION_ERROR, request);

        Map<String, String> fieldErrors = new LinkedHashMap<>();

        exception.getBindingResult().getFieldErrors().forEach(
                error -> fieldErrors.putIfAbsent(error.getField(), error.getDefaultMessage()));

        problem.setProperty("fieldErrors", fieldErrors);

        return ResponseEntity.badRequest().body(problem);
    }

    @ExceptionHandler(BusinessException.class)
    public ResponseEntity<ProblemDetail> handleBusinessException(BusinessException exception,
            HttpServletRequest request) {

        return buildProblem(HttpStatus.BAD_REQUEST, "Business rule violation",
                exception.getMessage(), ErrorCode.VALIDATION_ERROR, request);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ProblemDetail> handleUnexpectedException(Exception exception,
            HttpServletRequest request) {

        // Log the complete exception on the server.
        // Never expose stack traces or internal details to clients.

        return buildProblem(HttpStatus.INTERNAL_SERVER_ERROR, "Internal Server Error",
                "An unexpected error occurred", ErrorCode.INTERNAL_SERVER_ERROR, request);
    }

    @ExceptionHandler(AuthenticationException.class)
    public ResponseEntity<ProblemDetail> handleAuthenticationException(
            AuthenticationException exception, HttpServletRequest request) {

        return buildProblem(HttpStatus.UNAUTHORIZED, "Authentication failed",
                "Invalid email or password", ErrorCode.INVALID_CREDENTIALS, request);
    }

    @ExceptionHandler(InvalidCurrentPasswordException.class)
    public ResponseEntity<ProblemDetail> handleInvalidCurrentPassword(
            InvalidCurrentPasswordException exception, HttpServletRequest request) {

        return buildProblem(HttpStatus.BAD_REQUEST, "Invalid current password",
                exception.getMessage(), ErrorCode.INVALID_CURRENT_PASSWORD, request);
    }

    @ExceptionHandler(InvalidPasswordResetTokenException.class)
    public ResponseEntity<ProblemDetail> handleInvalidPasswordResetToken(
            InvalidPasswordResetTokenException exception, HttpServletRequest request) {

        return buildProblem(HttpStatus.BAD_REQUEST, "Invalid password reset token",
                exception.getMessage(), ErrorCode.INVALID_PASSWORD_RESET_TOKEN, request);
    }

    private ResponseEntity<ProblemDetail> buildProblem(HttpStatus status, String title,
            String detail, ErrorCode code, HttpServletRequest request) {

        var problem = createProblem(status, title, detail, code, request);

        return ResponseEntity.status(status).body(problem);
    }

    private ProblemDetail createProblem(HttpStatus status, String title, String detail,
            ErrorCode code, HttpServletRequest request) {

        var problem = ProblemDetail.forStatus(status);

        problem.setTitle(title);
        problem.setDetail(detail);
        problem.setInstance(URI.create(request.getRequestURI()));

        problem.setProperty("code", code.name());
        problem.setProperty("timestamp", clock.instant());

        return problem;
    }
}
