package io.github.bookofraj.approvalflow.gateway;

import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.reactive.result.method.annotation.ResponseEntityExceptionHandler;

/**
 * Writes the gateway's own errors as {@link ProblemDetail}, like the services do. The base class covers
 * every {@code ResponseStatusException}, such as 401, 404 and 503.
 */
@RestControllerAdvice
class ApiExceptionHandler extends ResponseEntityExceptionHandler {

    /** Thrown by the gateway's rate limiter. */
    @ExceptionHandler
    ProblemDetail handle(HttpClientErrorException.TooManyRequests e) {
        return ProblemDetail.forStatusAndDetail(
                HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Wait a moment and try again");
    }
}
