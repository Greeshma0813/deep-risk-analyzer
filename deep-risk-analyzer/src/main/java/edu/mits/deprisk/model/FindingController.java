package edu.mits.deprisk.model;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/api/findings")
public class FindingController {
    private final NormalizedFindingRepository findings;

    public FindingController(NormalizedFindingRepository findings) {
        this.findings = findings;
    }

    public record FindingRequest(String stableKey, String projectId, String scanId, String findingType, String scanner,
                                 String ruleId, String advisoryId, String severity, String confidence,
                                 String reachabilityState, String title, String description) {}

    @PostMapping
    public NormalizedFinding create(@RequestBody FindingRequest request) {
        if (request.stableKey() == null || request.stableKey().isBlank()) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "stableKey is required");
        }
        NormalizedFinding finding = findings.findByStableKey(request.stableKey()).orElseGet(() ->
                findings.save(new NormalizedFinding(request.stableKey(), request.projectId(), request.scanId(),
                        request.findingType(), request.scanner(), request.ruleId(), request.advisoryId(),
                        request.severity(), request.confidence(), request.reachabilityState(), request.title(),
                        request.description())));
        return finding;
    }

    @GetMapping
    public Page<NormalizedFinding> list(@RequestParam(required = false) String status,
                                        @RequestParam(required = false) String severity,
                                        Pageable pageable) {
        if (status != null) return findings.findByStatus(status, pageable);
        if (severity != null) return findings.findBySeverity(severity, pageable);
        return findings.findAll(pageable);
    }

    @PostMapping("/{id}/status")
    public NormalizedFinding status(@PathVariable Long id, @RequestBody StatusRequest request) {
        NormalizedFinding finding = findings.findById(id)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Finding not found"));
        if (!java.util.Set.of("OPEN", "SUPPRESSED", "RESOLVED").contains(request.status())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid status");
        }
        finding.setStatus(request.status());
        return findings.save(finding);
    }

    public record StatusRequest(String status) {}
}
