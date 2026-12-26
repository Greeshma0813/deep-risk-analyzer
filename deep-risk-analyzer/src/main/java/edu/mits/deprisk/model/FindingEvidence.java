package edu.mits.deprisk.model;

import jakarta.persistence.*;

@Entity
@Table(name = "finding_evidence")
public class FindingEvidence {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "finding_id")
    private NormalizedFinding finding;
    private String evidenceType;
    @Column(length = 8000)
    private String content;
    private String sourceUri;
    private Integer startLine;
    private Integer endLine;

    protected FindingEvidence() {}

    public FindingEvidence(NormalizedFinding finding, String evidenceType, String content, String sourceUri,
                           Integer startLine, Integer endLine) {
        this.finding = finding;
        this.evidenceType = evidenceType;
        this.content = content;
        this.sourceUri = sourceUri;
        this.startLine = startLine;
        this.endLine = endLine;
    }

    public String getEvidenceType() { return evidenceType; }
    public String getContent() { return content; }
    public String getSourceUri() { return sourceUri; }
    public Integer getStartLine() { return startLine; }
    public Integer getEndLine() { return endLine; }
}
