package edu.mits.deprisk.model;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Entity
@Table(name = "normalized_findings", uniqueConstraints = @UniqueConstraint(columnNames = "stable_key"))
public class NormalizedFinding {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @Column(name = "stable_key", nullable = false)
    private String stableKey;
    private String projectId;
    private String scanId;
    private String findingType;
    private String scanner;
    private String ruleId;
    private String advisoryId;
    private String severity;
    private String confidence;
    private String reachabilityState;
    private String title;
    @Column(length = 4000)
    private String description;
    private String status = "OPEN";
    private Instant createdAt = Instant.now();

    @OneToMany(mappedBy = "finding", cascade = CascadeType.ALL, orphanRemoval = true)
    private List<FindingEvidence> evidence = new ArrayList<>();

    protected NormalizedFinding() {}

    public NormalizedFinding(String stableKey, String projectId, String scanId, String findingType, String scanner,
                             String ruleId, String advisoryId, String severity, String confidence,
                             String reachabilityState, String title, String description) {
        this.stableKey = stableKey;
        this.projectId = projectId;
        this.scanId = scanId;
        this.findingType = findingType;
        this.scanner = scanner;
        this.ruleId = ruleId;
        this.advisoryId = advisoryId;
        this.severity = severity;
        this.confidence = confidence;
        this.reachabilityState = reachabilityState;
        this.title = title;
        this.description = description;
    }

    public Long getId() { return id; }
    public String getStableKey() { return stableKey; }
    public String getProjectId() { return projectId; }
    public String getScanId() { return scanId; }
    public String getFindingType() { return findingType; }
    public String getScanner() { return scanner; }
    public String getRuleId() { return ruleId; }
    public String getAdvisoryId() { return advisoryId; }
    public String getSeverity() { return severity; }
    public String getConfidence() { return confidence; }
    public String getReachabilityState() { return reachabilityState; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    public Instant getCreatedAt() { return createdAt; }
    public List<FindingEvidence> getEvidence() { return evidence; }
}
