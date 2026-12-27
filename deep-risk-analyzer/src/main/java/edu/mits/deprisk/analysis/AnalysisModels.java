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
            String analysisStatus,
            RiskAssessment risk) {
    }

    public record RiskAssessment(
            double advisorySeverity,
            double reachabilityConfidence,
            double semanticConstraintMatch,
            double dependencyExposure,
            double sourceRuntimeExposure,
            double fixAvailability,
            double evidenceConfidence,
            double rawRisk,
            double finalRisk,
            String level,
            String severityRemediation,
            String reachabilityState,
            List<String> explanation,
            List<String> missingEvidence) {}

    public record AnalysisResponse(
            String project,
            int dependencyCount,
            int findingCount,
            List<Dependency> dependencies,
            List<Finding> findings,
            List<String> limitations) {
    }
}