package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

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
    void rejectsDocumentTypes() {
        String pom = "<!DOCTYPE project [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><project>&xxe;</project>";

        assertThrows(IllegalArgumentException.class, () -> service.analyze(pom));
    }
}