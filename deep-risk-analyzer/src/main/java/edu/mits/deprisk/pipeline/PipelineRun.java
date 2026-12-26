package edu.mits.deprisk.pipeline;

import jakarta.persistence.CascadeType;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.OneToMany;
import jakarta.persistence.OrderBy;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "pipeline_runs")
public class PipelineRun {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private String pipelineId;

    @Column(nullable = false)
    private String branch;

    private String commitSha;
    @Column(nullable = false)
    private String status;
    private Instant startedAt;
    private Instant finishedAt;

    @OneToMany(mappedBy = "pipeline", cascade = CascadeType.ALL, orphanRemoval = true, fetch = FetchType.EAGER)
    @OrderBy("id ASC")
    private List<PipelineStage> stages = new ArrayList<>();

    protected PipelineRun() {}

    public PipelineRun(String pipelineId, String branch, String commitSha, String status, Instant startedAt) {
        this.pipelineId = pipelineId;
        this.branch = branch;
        this.commitSha = commitSha;
        this.status = status;
        this.startedAt = startedAt;
    }

    public Long getId() { return id; }
    public String getPipelineId() { return pipelineId; }
    public String getBranch() { return branch; }
    public String getCommitSha() { return commitSha; }
    public void setCommitSha(String commitSha) { this.commitSha = commitSha; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getStartedAt() { return startedAt; }
    public Instant getFinishedAt() { return finishedAt; }
    public void setFinishedAt(Instant finishedAt) { this.finishedAt = finishedAt; }
    public List<PipelineStage> getStages() { return stages; }
}
