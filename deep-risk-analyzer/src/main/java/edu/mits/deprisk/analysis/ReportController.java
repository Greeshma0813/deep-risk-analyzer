package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import edu.mits.deprisk.analysis.AnalysisModels.Finding;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/reports")
public class ReportController {
    private final PomAnalysisService analysisService;
    private final ObjectMapper objectMapper;

    public ReportController(PomAnalysisService analysisService, ObjectMapper objectMapper) {
        this.analysisService = analysisService;
        this.objectMapper = objectMapper;
    }

    @PostMapping(value = "/sarif", consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE},
            produces = "application/sarif+json")
    public ResponseEntity<String> sarif(@RequestBody(required = false) String pomXml) {
        AnalysisResponse response = analysisService.analyze(pomXml);
        ObjectNode sarif = objectMapper.createObjectNode();
        sarif.put("version", "2.1.0");
        sarif.put("$schema", "https://json.schemastore.org/sarif-2.1.0.json");
        ArrayNode runs = sarif.putArray("runs");
        ObjectNode run = runs.addObject();
        run.put("tool", objectMapper.createObjectNode()
                .set("driver", objectMapper.createObjectNode()
                        .put("name", "DepRisk-X")
                        .put("informationUri", "https://github.com/Greeshma0813/deep-risk-analyzer")
                        .put("version", "0.1.0")));
        ArrayNode results = run.putArray("results");
        for (Finding finding : response.findings()) {
            ObjectNode result = results.addObject();
            result.put("ruleId", finding.cve());
            result.put("level", sarifLevel(finding.severity()));
            result.put("message", objectMapper.createObjectNode()
                    .put("text", finding.explanation()));
            result.set("properties", objectMapper.createObjectNode()
                    .put("dependency", finding.dependency())
                    .put("analysisStatus", finding.analysisStatus())
                    .put("riskLevel", finding.risk().level())
                    .put("finalRisk", finding.risk().finalRisk())
                    .put("severityRemediation", finding.risk().severityRemediation())
                    .put("reachabilityState", finding.risk().reachabilityState()));
        }
        return ResponseEntity.ok(sarif.toPrettyString());
    }

    @PostMapping(value = "/spdx", consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE},
            produces = "application/spdx+json")
    public ResponseEntity<String> spdx(@RequestBody(required = false) String pomXml) {
        AnalysisResponse response = analysisService.analyze(pomXml);
        ObjectNode spdx = objectMapper.createObjectNode();
        spdx.put("spdxVersion", "SPDX-2.3");
        spdx.put("dataLicense", "CC0-1.0");
        spdx.put("SPDXID", "SPDXRef-DOCUMENT");
        spdx.put("name", response.project());
        spdx.put("documentNamespace", "https://deprisk.local/spdx/" + response.project());
        ArrayNode packages = spdx.putArray("packages");
        response.dependencies().forEach(dependency -> {
            ObjectNode pkg = packages.addObject();
            pkg.put("name", dependency.artifactId());
            pkg.put("SPDXID", "SPDXRef-Package-" + packages.size());
            pkg.put("versionInfo", dependency.version());
            pkg.put("downloadLocation", "NOASSERTION");
            pkg.put("filesAnalyzed", false);
        });
        spdx.putArray("relationships").addObject()
                .put("spdxElementId", "SPDXRef-DOCUMENT")
                .put("relationshipType", "DESCRIBES")
                .put("relatedSpdxElement", "NOASSERTION");
        return ResponseEntity.ok(spdx.toPrettyString());
    }

    private String sarifLevel(String severity) {
        return switch (severity == null ? "" : severity.toUpperCase()) {
            case "CRITICAL", "HIGH" -> "error";
            case "MEDIUM", "MODERATE" -> "warning";
            default -> "note";
        };
    }
}
