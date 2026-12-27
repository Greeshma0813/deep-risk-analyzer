package edu.mits.deprisk.analysis;

import java.util.List;
import java.util.Map;

public final class RiskModel {
    private RiskModel() {}

    public record SeverityProfile(String severity, double score, String remediation) {}
    public record Inputs(double advisorySeverity, double reachabilityConfidence, double semanticConstraintMatch,
                         double dependencyExposure, double sourceRuntimeExposure, double fixAvailability,
                         double evidenceConfidence) {}

    public static final Map<String, SeverityProfile> SEVERITIES = Map.of(
            "CRITICAL", new SeverityProfile("CRITICAL", 1.0,
                    "Immediately isolate or remove the affected dependency; upgrade to a vendor-fixed version and validate the application."),
            "HIGH", new SeverityProfile("HIGH", 0.75,
                    "Prioritize remediation in the current release cycle; upgrade or replace the affected dependency and run focused security tests."),
            "MEDIUM", new SeverityProfile("MEDIUM", 0.5,
                    "Plan remediation and dependency upgrade; verify affected APIs and add regression coverage."),
            "LOW", new SeverityProfile("LOW", 0.25,
                    "Track and remediate opportunistically; upgrade where compatible and document accepted risk if deferred."));

    public static final Inputs DEFAULT_MISSING_EVIDENCE = new Inputs(
            0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.55);

    public static SeverityProfile severity(String severity) {
        return SEVERITIES.getOrDefault(severity == null ? "" : severity.toUpperCase(),
                new SeverityProfile("UNKNOWN", 0.1,
                        "Do not infer exploitability; obtain advisory and dependency evidence before remediation."));
    }

    public static Result calculate(String severity, Inputs supplied) {
        SeverityProfile profile = severity(severity);
        Inputs inputs = supplied == null ? DEFAULT_MISSING_EVIDENCE : supplied;

        double rawRisk = 0.30 * profile.score()
                + 0.25 * clamp(inputs.reachabilityConfidence())
                + 0.15 * clamp(inputs.semanticConstraintMatch())
                + 0.10 * clamp(inputs.dependencyExposure())
                + 0.10 * clamp(inputs.sourceRuntimeExposure())
                + 0.10 * clamp(inputs.fixAvailability());
        double finalRisk = rawRisk * clamp01(inputs.evidenceConfidence());

        String level = level(finalRisk);
        List<String> missing = List.of(
                "Reachability/entry-point evidence",
                "Semantic constraint evidence",
                "Source/runtime exposure evidence",
                "Validated fixed-version evidence");
        return new Result(profile, round(rawRisk), round(finalRisk), level,
                inputs.evidenceConfidence(), missing);
    }

    public static String level(double finalRisk) {
        if (finalRisk < 0.40) return "LOW";
        if (finalRisk < 0.70) return "MEDIUM";
        if (finalRisk < 0.90) return "HIGH";
        return "CRITICAL";
    }

    private static double clamp01(double value) {
        return Math.max(0.0, Math.min(1.0, value));
    }

    private static double clamp(double value) {
        return clamp01(value);
    }

    private static double round(double value) {
        return Math.round(value * 1000.0) / 1000.0;
    }

    public record Result(SeverityProfile severity, double rawRisk, double finalRisk, String level,
                         double evidenceConfidence, List<String> missingEvidence) {}
}
