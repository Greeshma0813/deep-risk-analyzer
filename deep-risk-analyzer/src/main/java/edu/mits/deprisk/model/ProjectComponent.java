package edu.mits.deprisk.model;

import jakarta.persistence.*;

@Entity
@Table(name = "components")
public class ProjectComponent {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;
    private String ecosystem;
    private String name;
    private String version;
    private String purl;
    private String bomRef;
    private String source;
    private String resolutionConfidence;

    protected ProjectComponent() {}
    public ProjectComponent(String ecosystem, String name, String version, String purl, String bomRef, String source,
                            String resolutionConfidence) {
        this.ecosystem = ecosystem;
        this.name = name;
        this.version = version;
        this.purl = purl;
        this.bomRef = bomRef;
        this.source = source;
        this.resolutionConfidence = resolutionConfidence;
    }
    public Long getId() { return id; }
    public String getEcosystem() { return ecosystem; }
    public String getName() { return name; }
    public String getVersion() { return version; }
    public String getPurl() { return purl; }
    public String getBomRef() { return bomRef; }
    public String getSource() { return source; }
    public String getResolutionConfidence() { return resolutionConfidence; }
}
