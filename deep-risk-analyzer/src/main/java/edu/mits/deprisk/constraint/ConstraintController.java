package edu.mits.deprisk.constraint;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.util.*;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/constraints")
public class ConstraintController {
    private static final Pattern DSL = Pattern.compile("^[A-Za-z][A-Za-z0-9_.]*(\\s+(REQUIRES|GUARDS|NOT_REQUIRES)\\s+[A-Za-z][A-Za-z0-9_.]*)+$");

    public record Request(String expression) {}
    public record Response(boolean valid, String normalized, List<String> assumptions) {}

    @PostMapping("/validate")
    public Response validate(@RequestBody Request request) {
        if (request.expression() == null || request.expression().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "expression is required");
        }
        String expression = request.expression().trim();
        boolean valid = DSL.matcher(expression).matches();
        if (!valid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Expected DSL: API REQUIRES package.Class.method");
        }
        return new Response(true, expression,
                List.of("Deterministic grammar validation only.", "No executable rule or exploit claim is generated."));
    }
}
