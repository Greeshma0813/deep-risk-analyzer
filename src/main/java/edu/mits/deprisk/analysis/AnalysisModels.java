package edu.mits.deprisk.analysis;

import java.util.List;

public final class AnalysisModels {
    private AnalysisModels() {
    }

    public record Dependency(String groupId, String artifactId, String version, String scope) {
        public String coordinate() {
            return groupId + ":" + artifactId + ":" + version;
        }
    }

    public record Finding(
            String cve,
            String severity,
            String dependency,
            String affectedRange,
            String explanation,
            String recommendation,
            String analysisStatus) {
    }

    public record AnalysisResponse(
            String project,
            int dependencyCount,
            int findingCount,
            List<Dependency> dependencies,
            List<Finding> findings,
            List<String> limitations) {
    }
}