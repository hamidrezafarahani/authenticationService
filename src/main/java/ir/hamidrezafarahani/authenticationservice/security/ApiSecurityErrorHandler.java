package ir.hamidrezafarahani.authenticationservice.security;

import java.io.IOException;
import java.net.URI;
import java.time.Clock;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import ir.hamidrezafarahani.authenticationservice.enums.ErrorCode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import tools.jackson.databind.ObjectMapper;

@Component
@RequiredArgsConstructor
public class ApiSecurityErrorHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final Clock clock;
    private final ObjectMapper objectMapper;

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
            AuthenticationException exception) throws IOException {

        writeError(response, HttpStatus.UNAUTHORIZED, "Unauthorized", "Authentication is required",
                ErrorCode.INVALID_CREDENTIALS, request);
    }

    @Override
    public void handle(HttpServletRequest request, HttpServletResponse response,
            AccessDeniedException exception) throws IOException {

        writeError(response, HttpStatus.FORBIDDEN, "Forbidden",
                "You do not have permission to access this resource", ErrorCode.ACCESS_DENIED,
                request);
    }

    private void writeError(HttpServletResponse response, HttpStatus status, String title,
            String detail, ErrorCode code, HttpServletRequest request) throws IOException {

        var problem = ProblemDetail.forStatus(status);

        problem.setTitle(title);
        problem.setDetail(detail);
        problem.setInstance(URI.create(request.getRequestURI()));
        problem.setProperty("code", code.name());
        problem.setProperty("timestamp", clock.instant());

        response.setStatus(status.value());
        response.setContentType("application/problem+json");

        objectMapper.writeValue(response.getOutputStream(), problem);
    }
}
