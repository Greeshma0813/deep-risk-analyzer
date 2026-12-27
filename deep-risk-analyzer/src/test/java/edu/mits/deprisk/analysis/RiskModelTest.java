package edu.mits.deprisk.analysis;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

class RiskModelTest {
    @Test
    void severityProfilesHaveConfiguredScores() {
        assertEquals(1.0, RiskModel.severity("CRITICAL").score());
        assertEquals(0.75, RiskModel.severity("HIGH").score());
        assertEquals(0.5, RiskModel.severity("MEDIUM").score());
        assertEquals(0.25, RiskModel.severity("LOW").score());
    }

    @Test
    void missingEvidenceUsesExplicitDefaults() {
        RiskModel.Result result = RiskModel.calculate("HIGH", RiskModel.DEFAULT_MISSING_EVIDENCE);
        assertEquals(4, result.missingEvidence().size());
        assertEquals("LOW", result.level());
        assertEquals(0.55, result.evidenceConfidence());
    }

    @Test
    void remediationIsAvailableForEachSeverity() {
        for (String severity : new String[]{"CRITICAL", "HIGH", "MEDIUM", "LOW"}) {
            assertFalse(RiskModel.severity(severity).remediation().isBlank());
        }
    }
}
