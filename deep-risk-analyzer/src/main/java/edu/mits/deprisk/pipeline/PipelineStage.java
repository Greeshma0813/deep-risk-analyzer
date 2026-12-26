package edu.mits.deprisk.pipeline;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import org.hibernate.annotations.ColumnDefault;

import java.time.Instant;

@Entity
@Table(name = "pipeline_stages")
public class PipelineStage {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "pipeline_run_id", nullable = false)
    private PipelineRun pipeline;

    @Column(nullable = false)
    private String name;
    @Column(unique = true)
    private String jobId;
    @Column(nullable = false)
    @ColumnDefault("'test'")
    private String stage = "test";
    @Column(nullable = false)
    @ColumnDefault("'code-quality'")
    private String category = "code-quality";
    @Column(length = 1024)
    @ColumnDefault("''")
    private String dependencies = "";
    @Column(nullable = false)
    private String status;
    private Instant startedAt;
    private Instant finishedAt;
    @Column(length = 2048)
    private String logPath;
    @Column(length = 2048)
    private String reportPath;

    protected PipelineStage() {}

    public PipelineStage(PipelineRun pipeline, String name, String status) {
        this.pipeline = pipeline;
        this.name = name;
        this.jobId = pipeline.getPipelineId() + "-" + name;
        this.status = status;
        applyDefaults(name);
    }

    private void applyDefaults(String name) {
        stage = switch (name) {
            case "build" -> "build";
            case "sbom", "osv", "semgrep", "gitleaks", "trivy", "grype" -> "test";
            case "deploy", "deploy-staging" -> "deploy";
            default -> "test";
        };
        category = switch (name) {
            case "semgrep" -> "code-quality";
            case "gitleaks" -> "security";
            case "trivy", "grype", "osv", "sbom" -> "security";
            default -> "build";
        };
        dependencies = "build".equals(name) || "validate".equals(name) ? "" : "build";
    }

    public String getName() { return name; }
    public String getJobId() { return jobId; }
    public String getStage() { return stage; }
    public void setStage(String stage) { this.stage = stage; }
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    public String getDependencies() { return dependencies; }
    public void setDependencies(String dependencies) { this.dependencies = dependencies; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getStartedAt() { return startedAt; }
    public void setStartedAt(Instant startedAt) { this.startedAt = startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }
    public String getLogPath() { return logPath; }
    public void setLogPath(String logPath) { this.logPath = logPath; }
    public String getReportPath() { return reportPath; }
    public void setReportPath(String reportPath) { this.reportPath = reportPath; }
}
