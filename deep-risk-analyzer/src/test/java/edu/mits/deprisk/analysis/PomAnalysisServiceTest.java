package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PomAnalysisServiceTest {
    private final PomAnalysisService service = new PomAnalysisService();

    @Test
    void reportsLog4ShellForAffectedVersionResolvedFromProperty() {
        String pom = """
                <project xmlns="http://maven.apache.org/POM/4.0.0">
                  <modelVersion>4.0.0</modelVersion>
                  <artifactId>demo-app</artifactId>
                  <properties><log4j.version>2.14.1</log4j.version></properties>
                  <dependencies>
                    <dependency>
                      <groupId>org.apache.logging.log4j</groupId>
                      <artifactId>log4j-core</artifactId>
                      <version>${log4j.version}</version>
                    </dependency>
                  </dependencies>
                </project>
                """;

        AnalysisResponse response = service.analyze(pom);

        assertEquals("demo-app", response.project());
        assertEquals(1, response.dependencyCount());
        assertEquals("CVE-2021-44228", response.findings().get(0).cve());
        assertEquals("UNKNOWN", response.findings().get(0).risk().reachabilityState());
        assertEquals("LOW", response.findings().get(0).risk().level());
        assertEquals(0.44, response.findings().get(0).risk().rawRisk());
        assertEquals(0.242, response.findings().get(0).risk().finalRisk());
    }

    @Test
    void doesNotReportPatchedVersion() {
        String pom = """
                <project><artifactId>patched-app</artifactId><dependencies>
                  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.17.1</version></dependency>
                </dependencies></project>
                """;

        assertEquals(0, service.analyze(pom).findingCount());
    }

    @Test
    void reportsOfflineOsvMatchForDirectMavenDependency() {
        String pom = """
                <project><artifactId>osv-app</artifactId><dependencies>
                  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.9</version></dependency>
                </dependencies></project>
                """;

        AnalysisResponse response = service.analyze(pom);

        assertEquals(1, response.findingCount());
        assertEquals("CVE-2022-42889", response.findings().get(0).cve());
        assertEquals("org.apache.commons:commons-text:1.9", response.findings().get(0).dependency());
        assertEquals("VERSION_MATCH_ONLY", response.findings().get(0).analysisStatus());
    }

    @Test
    void doesNotMatchOfflineOsvAdvisoryAtFixedVersion() {
        String pom = """
                <project><artifactId>fixed-app</artifactId><dependencies>
                  <dependency><groupId>org.apache.commons</groupId><artifactId>commons-text</artifactId><version>1.10.0</version></dependency>
                </dependencies></project>
                """;

        assertEquals(0, service.analyze(pom).findingCount());
    }

    @Test
    void rejectsDocumentTypes() {
        String pom = "<!DOCTYPE project [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><project>&xxe;</project>";

        IllegalArgumentException exception = assertThrows(IllegalArgumentException.class, () -> service.analyze(pom));
        assertEquals("DOCTYPE declarations are not allowed in pom.xml documents.", exception.getMessage());
    }

    @Test
    void rejectsMalformedXml() {
        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> service.analyze("<project><artifactId>broken</project>"));
        assertEquals("Submitted pom.xml is malformed or is not well-formed XML.", exception.getMessage());
    }

    @Test
    void rejectsNullAndBlankInput() {
        assertEquals(
                "Request body must contain a Maven pom.xml document.",
                assertThrows(IllegalArgumentException.class, () -> service.analyze(null)).getMessage());
        assertEquals(
                "Request body must contain a Maven pom.xml document.",
                assertThrows(IllegalArgumentException.class, () -> service.analyze("   ")).getMessage());
    }

    @Test
    void exportsSarifAndSpdxReports() {
        String pom = """
                <project><artifactId>report-app</artifactId><dependencies>
                  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
                </dependencies></project>
                """;
        ReportController reports = new ReportController(service, new ObjectMapper());

        ResponseEntity<String> sarif = reports.sarif(pom);
        ResponseEntity<String> spdx = reports.spdx(pom);

        assertTrue(sarif.getBody().contains("\"version\" : \"2.1.0\""));
        assertTrue(spdx.getBody().contains("\"spdxVersion\" : \"SPDX-2.3\""));
    }
}