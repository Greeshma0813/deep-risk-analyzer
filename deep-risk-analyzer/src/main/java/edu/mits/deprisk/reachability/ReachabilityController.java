package edu.mits.deprisk.reachability;

import org.springframework.web.bind.annotation.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.stream.Collectors;

@RestController
@RequestMapping("/api/reachability")
public class ReachabilityController {
    public record Request(String sourcePath) {}
    public record Response(String state, String evidence, List<String> inventory) {}

    @PostMapping("/analyze")
    public Response analyze(@RequestBody Request request) throws Exception {
        Path source = Path.of(request.sourcePath()).toAbsolutePath().normalize();
        if (!Files.isDirectory(source)) return new Response("UNKNOWN", "Source path is not accessible.", List.of());

        List<Path> jars = new ArrayList<>();
        try (var paths = Files.walk(source)) {
            paths.filter(path -> path.toString().endsWith(".jar"))
                    .filter(path -> path.toString().contains("/target/"))
                    .limit(20).forEach(jars::add);
        }
        if (jars.isEmpty()) return new Response("UNKNOWN", "No built JAR artifacts found for JDeps analysis.", List.of());

        Path jdeps = locateJdeps();
        if (jdeps == null) return new Response("UNKNOWN", "JDeps executable is not available.", List.of());

        List<String> inventory = new ArrayList<>();
        for (Path jar : jars) {
            Process process = new ProcessBuilder(jdeps.toString(), "-summary", jar.toString())
                    .redirectErrorStream(true).start();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                inventory.addAll(reader.lines().collect(Collectors.toList()));
            }
            process.waitFor();
        }
        return new Response("LIKELY_REACHED", "JDeps dependency inventory produced; application/API path is not proven.",
                inventory.stream().distinct().limit(500).toList());
    }

    private Path locateJdeps() {
        for (String candidate : List.of("/usr/bin/jdeps", "/usr/local/bin/jdeps",
                System.getProperty("java.home") + "/bin/jdeps")) {
            if (Files.isExecutable(Path.of(candidate))) return Path.of(candidate);
        }
        return null;
    }
}
