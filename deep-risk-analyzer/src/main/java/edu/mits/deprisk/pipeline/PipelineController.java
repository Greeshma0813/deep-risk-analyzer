package edu.mits.deprisk.pipeline;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.transaction.annotation.Transactional;

import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

@RestController
@RequestMapping("/api/pipelines")
@Transactional
public class PipelineController {
    private final PipelineRunRepository runs;
    private final PipelineStageRepository stages;
    private final PipelineExecutor executor;

    public PipelineController(PipelineRunRepository runs, PipelineStageRepository stages, PipelineExecutor executor) {
        this.runs = runs;
        this.stages = stages;
        this.executor = executor;
    }

    public record CreateRequest(String branch, String commitSha, List<String> stages) {}
    public record ExecuteRequest(String sourceType, String source, String branch) {}
    public record StageRequest(String status, String logPath, String reportPath) {}
    public record PipelineResponse(String pipelineId, String branch, String commitSha, String status, String startedAt,
                                   String finishedAt, List<StageResponse> stages) {}
    public record StageResponse(String jobId, String name, String stage, String category, String dependencies,
                                String status, String startedAt, String finishedAt, String logPath, String reportPath) {}

    @PostMapping
    public PipelineResponse create(@RequestBody CreateRequest request) {
        if (request.branch() == null || request.branch().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "branch is required");
        }
        String pipelineId = "pipeline-" + java.time.Instant.now().toEpochMilli();
        PipelineRun pipeline = new PipelineRun(pipelineId, request.branch().trim(),
                request.commitSha() == null ? "" : request.commitSha().trim(), "RUNNING", java.time.Instant.now());
        List<String> stageNames = request.stages() == null || request.stages().isEmpty()
                ? List.of("build", "sbom", "osv", "semgrep", "gitleaks", "trivy", "grype")
                : request.stages();
        for (String stageName : stageNames) {
            PipelineStage stage = new PipelineStage(pipeline, stageName, "PENDING");
            pipeline.getStages().add(stage);
        }
        runs.save(pipeline);
        return response(pipeline);
    }

    @PostMapping("/execute")
    public PipelineResponse execute(@RequestBody ExecuteRequest request) {
        if (request.sourceType() == null || request.source() == null || request.source().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "sourceType and source are required");
        }
        String branch = "git".equalsIgnoreCase(request.sourceType())
                ? (request.branch() == null || request.branch().isBlank() ? "main" : request.branch().trim())
                : "local";
        PipelineResponse created = create(new CreateRequest(branch, "", null));
        executor.execute(created.pipelineId(), request.sourceType(), request.source().trim(), branch);
        return created;
    }

    @PostMapping("/{pipelineId}/stages/{stageName}")
    public PipelineResponse updateStage(@PathVariable String pipelineId, @PathVariable String stageName,
                                        @RequestBody StageRequest request) {
        PipelineRun pipeline = runs.findByPipelineId(pipelineId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Pipeline not found"));
        PipelineStage stage = pipeline.getStages().stream()
                .filter(candidate -> candidate.getName().equals(stageName))
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Stage not found"));
        stage.setStatus(request.status());
        if (stage.getStartedAt() == null) stage.setStartedAt(java.time.Instant.now());
        if ("passed".equalsIgnoreCase(request.status()) || "failed".equalsIgnoreCase(request.status())) {
            stage.setFinishedAt(java.time.Instant.now());
        }
        stage.setLogPath(request.logPath());
        stage.setReportPath(request.reportPath());
        stages.save(stage);
        boolean complete = pipeline.getStages().stream().noneMatch(candidate ->
                "PENDING".equalsIgnoreCase(candidate.getStatus()) || "RUNNING".equalsIgnoreCase(candidate.getStatus()));
        pipeline.setStatus(complete
                ? (pipeline.getStages().stream().anyMatch(candidate -> "failed".equalsIgnoreCase(candidate.getStatus())) ? "FAILED" : "SUCCESS")
                : "RUNNING");
        if (complete) pipeline.setFinishedAt(java.time.Instant.now());
        runs.save(pipeline);
        return response(pipeline);
    }

    @PostMapping("/{pipelineId}/complete")
    public PipelineResponse complete(@PathVariable String pipelineId) {
        PipelineRun pipeline = runs.findByPipelineId(pipelineId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Pipeline not found"));
        boolean failed = pipeline.getStages().stream().anyMatch(stage -> "failed".equalsIgnoreCase(stage.getStatus()));
        pipeline.setStatus(failed ? "FAILED" : "SUCCESS");
        pipeline.setFinishedAt(java.time.Instant.now());
        runs.save(pipeline);
        return response(pipeline);
    }

    @GetMapping
    public List<PipelineResponse> list() {
        return runs.findAllByOrderByStartedAtDesc().stream().map(this::response).toList();
    }

    @GetMapping("/{pipelineId}")
    public PipelineResponse get(@PathVariable String pipelineId) {
        PipelineRun pipeline = runs.findByPipelineId(pipelineId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Pipeline not found"));
        return response(pipeline);
    }

    @GetMapping(value = "/{pipelineId}/stages/{stageName}/log", produces = MediaType.TEXT_PLAIN_VALUE)
    public ResponseEntity<String> log(@PathVariable String pipelineId, @PathVariable String stageName) {
        PipelineRun pipeline = runs.findByPipelineId(pipelineId)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Pipeline not found"));
        PipelineStage stage = pipeline.getStages().stream()
                .filter(candidate -> candidate.getName().equals(stageName))
                .findFirst()
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Stage not found"));
        if (stage.getLogPath() == null) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Log not available");
        }
        try {
            Path log = Path.of(stage.getLogPath()).toAbsolutePath().normalize();
            Path allowedRoot = Path.of(System.getProperty("java.io.tmpdir"), "deprisk-x-pipelines").toAbsolutePath().normalize();
            if (!log.startsWith(allowedRoot) || !Files.isRegularFile(log)) {
                throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Log not available");
            }
            return ResponseEntity.ok(Files.readString(log));
        } catch (java.io.IOException exception) {
            throw new ResponseStatusException(HttpStatus.INTERNAL_SERVER_ERROR, "Could not read log");
        }
    }

    private PipelineResponse response(PipelineRun pipeline) {
        return new PipelineResponse(pipeline.getPipelineId(), pipeline.getBranch(), pipeline.getCommitSha(),
                pipeline.getStatus(), text(pipeline.getStartedAt()), text(pipeline.getFinishedAt()),
                pipeline.getStages().stream().map(stage -> new StageResponse(stage.getJobId(), stage.getName(), stage.getStage(),
                        stage.getCategory(), stage.getDependencies(), stage.getStatus(),
                        text(stage.getStartedAt()), text(stage.getFinishedAt()), stage.getLogPath(), stage.getReportPath())).toList());
    }

    private String text(java.time.Instant instant) {
        return instant == null ? null : instant.toString();
    }
}
