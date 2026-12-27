package edu.mits.deprisk.pipeline;

import org.springframework.stereotype.Service;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

@Service
public class PipelineExecutor {
    private final PipelineRunRepository runs;
    private final PipelineStageRepository stages;
    private final ExecutorService executor = Executors.newCachedThreadPool();

    public PipelineExecutor(PipelineRunRepository runs, PipelineStageRepository stages) {
        this.runs = runs;
        this.stages = stages;
    }

    public void execute(String pipelineId, String sourceType, String source, String branch) {
        executor.submit(() -> executePipeline(pipelineId, sourceType, source, branch));
    }

    private void executePipeline(String pipelineId, String sourceType, String source, String branch) {
        PipelineRun pipeline = runs.findByPipelineId(pipelineId).orElse(null);
        if (pipeline == null) return;
        try {
            Path workspace = "git".equalsIgnoreCase(sourceType)
                    ? cloneRepository(pipelineId, source, branch)
                    : Path.of(source).toAbsolutePath().normalize();
            if (!Files.isDirectory(workspace)) throw new IOException("Source path does not exist: " + workspace);

            Path project = findProjectRoot(workspace);
            Path artifactRoot = Path.of(System.getProperty("java.io.tmpdir"), "deprisk-x-pipelines", pipelineId);
            Files.createDirectories(artifactRoot.resolve("logs"));
            Files.createDirectories(artifactRoot.resolve("reports"));

            String commit = gitOutput(workspace, "git", "rev-parse", "--short", "HEAD");
            pipeline.setCommitSha(commit.isBlank() ? pipeline.getCommitSha() : commit);

            StageResult buildResult = runStageFuture(pipeline, "build", project, artifactRoot, buildCommand(project));
            if (buildResult.failed()) {
                finishPipeline(pipeline, "FAILED");
                return;
            }

            List<Future<StageResult>> parallel = new ArrayList<>();
            parallel.add(executor.submit(() -> runStageFuture(pipeline, "sbom", project, artifactRoot,
                    List.of("syft", "dir:" + project, "-o", "cyclonedx-json=" + artifactRoot.resolve("reports/sbom.cdx.json")))));
            Path pom = findPom(project);
            boolean osvApplicable = pom != null && pomHasDependencies(pom);
            List<String> osvCommand = !osvApplicable
                    ? List.of()
                    : List.of("osv-scanner", "scan", "source", "-L", pom.toString(), "--format", "json", "--output-file",
                            artifactRoot.resolve("reports/osv.json").toString());
            parallel.add(executor.submit(() -> !osvApplicable
                    ? runNotApplicable(pipeline, "osv", project, artifactRoot,
                            pom == null ? "No supported dependency manifest was found." : "The POM contains no dependency declarations.")
                    : runStageFuture(pipeline, "osv", project, artifactRoot, osvCommand)));
            parallel.add(executor.submit(() -> runStageFuture(pipeline, "semgrep", project, artifactRoot,
                    List.of("semgrep", "scan", "--config", "auto", "--json", "--output",
                            artifactRoot.resolve("reports/semgrep.json").toString(), project.toString()))));
            parallel.add(executor.submit(() -> runStageFuture(pipeline, "gitleaks", project, artifactRoot,
                    List.of("gitleaks", "detect", "--source", project.toString(), "--no-git", "--report-format", "json",
                            "--report-path", artifactRoot.resolve("reports/gitleaks.json").toString()))));
            parallel.add(executor.submit(() -> runStageFuture(pipeline, "trivy", project, artifactRoot,
                    List.of("trivy", "fs", "--format", "json", "--output",
                            artifactRoot.resolve("reports/trivy.json").toString(), project.toString()))));
            parallel.add(executor.submit(() -> runStageFuture(pipeline, "grype", project, artifactRoot,
                    List.of("sh", "-c", "grype 'dir:" + project + "' -o json > '" + artifactRoot.resolve("reports/grype.json") + "'"))));

            boolean failed = false;
            for (Future<StageResult> future : parallel) {
                StageResult result = future.get();
                failed |= result.failed();
            }
            finishPipeline(pipeline, failed ? "FAILED" : "SUCCESS");
        } catch (Exception exception) {
            finishPipeline(pipeline, "FAILED");
        }
    }

    private Path cloneRepository(String pipelineId, String repositoryUrl, String branch) throws IOException, InterruptedException {
        Path workspace = Path.of(System.getProperty("java.io.tmpdir"), "deprisk-x-pipelines", pipelineId, "source");
        Files.createDirectories(workspace.getParent());
        List<String> command = new ArrayList<>(List.of("git", "clone", "--depth", "1"));
        if (branch != null && !branch.isBlank()) command.addAll(List.of("--branch", branch));
        command.addAll(List.of(repositoryUrl, workspace.toString()));
        runProcess(command, workspace.getParent(), null);
        return workspace;
    }

    private Path findProjectRoot(Path workspace) {
        if (Files.exists(workspace.resolve("pom.xml"))) return workspace;
        if (Files.exists(workspace.resolve("deep-risk-analyzer/pom.xml"))) return workspace.resolve("deep-risk-analyzer");
        return workspace;
    }

    private List<String> buildCommand(Path project) {
        Path wrapper = project.resolve("mvnw");
        if (Files.isExecutable(wrapper)
                && Files.isRegularFile(project.resolve(".mvn/wrapper/maven-wrapper.properties"))) {
            return List.of(wrapper.toString(), "test");
        }
        if (Files.isExecutable(project.resolve("gradlew"))) return List.of(project.resolve("gradlew").toString(), "test");
        String maven = findMavenExecutable();
        if (maven != null) return List.of(maven, "test");
        throw new IllegalStateException("Maven executable not found. Install Maven or add Maven to Spring Boot's PATH.");
    }

    private String findMavenExecutable() {
        for (String candidate : List.of("/opt/homebrew/bin/mvn", "/usr/local/bin/mvn", "/usr/bin/mvn")) {
            if (Files.isExecutable(Path.of(candidate))) return candidate;
        }

        Path home = Path.of(System.getProperty("user.home"));
        Path sdkman = home.resolve(".sdkman/candidates/maven/current/bin/mvn");
        if (Files.isExecutable(sdkman)) return sdkman.toString();

        Path distributions = home.resolve(".m2/wrapper/dists");
        if (Files.isDirectory(distributions)) {
            try (java.util.stream.Stream<Path> paths = Files.walk(distributions)) {
                return paths.filter(Files::isRegularFile)
                        .filter(path -> path.getFileName().toString().equals("mvn"))
                        .filter(path -> path.toString().contains("apache-maven"))
                        .map(Path::toString)
                        .sorted((left, right) -> right.compareTo(left))
                        .findFirst()
                        .orElse(null);
            } catch (IOException ignored) {}
        }
        return null;
    }

    private StageResult runStageFuture(PipelineRun pipeline, String stageName, Path project, Path artifactRoot,
                                       List<String> command) {
        updateStage(pipeline, stageName, "RUNNING", null, null);
        Path log = artifactRoot.resolve("logs/" + stageName + ".log");
        boolean passed;
        try {
            passed = runProcess(command, project, log) == 0;
        } catch (Exception exception) {
            passed = false;
            try { Files.writeString(log, exception.toString(), StandardCharsets.UTF_8); } catch (IOException ignored) {}
        }
        if (!passed && "osv".equals(stageName)) {
            try {
                String output = Files.readString(log).toLowerCase();
                if (output.contains("no package sources found") || output.contains("found 0 packages")) {
                    updateStage(pipeline, stageName, "NOT_APPLICABLE", log.toString(), null);
                    return new StageResult(true, false);
                }
            } catch (IOException ignored) {}
        }
        Path report = artifactRoot.resolve("reports/" + reportName(stageName));
        updateStage(pipeline, stageName, passed ? "passed" : "failed", log.toString(),
                Files.exists(report) ? report.toString() : null);
        return new StageResult(passed, !passed);
    }

    private StageResult runNotApplicable(PipelineRun pipeline, String stageName, Path project, Path artifactRoot,
                                         String reason) {
        Path log = artifactRoot.resolve("logs/" + stageName + ".log");
        try { Files.writeString(log, "NOT_APPLICABLE: " + reason + System.lineSeparator(), StandardCharsets.UTF_8); }
        catch (IOException ignored) {}
        updateStage(pipeline, stageName, "NOT_APPLICABLE", log.toString(), null);
        return new StageResult(true, false);
    }

    private Path findPom(Path project) {
        Path root = project.resolve("pom.xml");
        if (Files.isRegularFile(root)) return root;
        try (java.util.stream.Stream<Path> paths = Files.walk(project)) {
            return paths.filter(path -> path.getFileName().toString().equals("pom.xml"))
                    .filter(path -> !path.toString().contains("/target/"))
                    .findFirst().orElse(null);
        } catch (IOException exception) {
            return null;
        }
    }

    private boolean pomHasDependencies(Path pom) {
        try {
            String content = Files.readString(pom);
            return content.contains("<dependencies") || content.contains("<dependency>");
        } catch (IOException exception) {
            return false;
        }
    }

    private int runProcess(List<String> command, Path directory, Path log) throws IOException, InterruptedException {
        ProcessBuilder builder = new ProcessBuilder(command).directory(directory.toFile()).redirectErrorStream(true);
        Process process = builder.start();
        StringBuilder output = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) output.append(line).append(System.lineSeparator());
        }
        int status = process.waitFor();
        if (log != null) Files.writeString(log, output.toString(), StandardCharsets.UTF_8);
        return status;
    }

    private void updateStage(PipelineRun pipeline, String name, String status, String log, String report) {
        pipeline.getStages().stream().filter(stage -> stage.getName().equals(name)).findFirst().ifPresent(stage -> {
            stage.setStatus(status);
            if ("RUNNING".equals(status)) stage.setStartedAt(Instant.now());
            if ("passed".equals(status) || "failed".equals(status)) stage.setFinishedAt(Instant.now());
            stage.setLogPath(log);
            stage.setReportPath(report);
            stages.save(stage);
        });
    }

    private void finishPipeline(PipelineRun pipeline, String status) {
        pipeline.setStatus(status);
        pipeline.setFinishedAt(Instant.now());
        runs.save(pipeline);
    }

    private String gitOutput(Path directory, String... command) {
        try {
            Process process = new ProcessBuilder(command).directory(directory.toFile()).redirectErrorStream(true).start();
            String output;
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(process.getInputStream()))) {
                output = reader.lines().reduce("", (left, right) -> left + right);
            }
            process.waitFor();
            return output.trim();
        } catch (Exception exception) {
            return "";
        }
    }

    private String reportName(String stage) {
        return switch (stage) {
            case "sbom" -> "sbom.cdx.json";
            case "osv" -> "osv.json";
            case "semgrep" -> "semgrep.json";
            case "gitleaks" -> "gitleaks.json";
            case "trivy" -> "trivy.json";
            case "grype" -> "grype.json";
            default -> "";
        };
    }

    private record StageResult(boolean passed, boolean failed) {}
}
