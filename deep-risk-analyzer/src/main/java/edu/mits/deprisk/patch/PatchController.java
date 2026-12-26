package edu.mits.deprisk.patch;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

@RestController
@RequestMapping("/api/patch")
public class PatchController {
    public record Request(String repositoryPath, String fromCommit, String toCommit) {}
    public record Response(String repository, String commitRange, String diff, String caveat) {}

    @PostMapping("/diff")
    public Response diff(@RequestBody Request request) throws Exception {
        Path repository = Path.of(request.repositoryPath()).toAbsolutePath().normalize();
        if (!Files.isDirectory(repository.resolve(".git"))) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Not a Git repository");
        }
        String range = (request.fromCommit() == null ? "HEAD~1" : request.fromCommit())
                + ".." + (request.toCommit() == null ? "HEAD" : request.toCommit());
        Process process = new ProcessBuilder("git", "-C", repository.toString(), "diff", "--stat", range)
                .redirectErrorStream(true).start();
        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            reader.lines().forEach(line -> output.append(line).append(System.lineSeparator()));
        }
        process.waitFor();
        return new Response(repository.toString(), range, output.toString(),
                "Stat-only patch evidence; human review is required before API or rule inference.");
    }
}
