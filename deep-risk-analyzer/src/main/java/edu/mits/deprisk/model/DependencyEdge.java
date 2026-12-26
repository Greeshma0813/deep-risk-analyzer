package edu.mits.deprisk.model;

import jakarta.persistence.*;

@Entity
@Table(name = "dependency_edges")
public class DependencyEdge {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private Long sourceComponentId;
    private Long targetComponentId;
    private String scope;
    private Integer depth;
    @Column(length = 4000)
    private String evidence;

    protected DependencyEdge() {}
    public DependencyEdge(Long sourceComponentId, Long targetComponentId, String scope, Integer depth, String evidence) {
        this.sourceComponentId = sourceComponentId;
        this.targetComponentId = targetComponentId;
        this.scope = scope;
        this.depth = depth;
        this.evidence = evidence;
    }
    public Long getId() { return id; }
    public Long getSourceComponentId() { return sourceComponentId; }
    public Long getTargetComponentId() { return targetComponentId; }
    public String getScope() { return scope; }
    public Integer getDepth() { return depth; }
    public String getEvidence() { return evidence; }
}
