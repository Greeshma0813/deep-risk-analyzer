package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import org.springframework.http.MediaType;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class AnalysisController {
    private final PomAnalysisService analysisService;

    public AnalysisController(PomAnalysisService analysisService) {
        this.analysisService = analysisService;
    }

    @PostMapping(value = "/analyze", consumes = {MediaType.APPLICATION_XML_VALUE, MediaType.TEXT_XML_VALUE}, produces = MediaType.APPLICATION_JSON_VALUE)
    public AnalysisResponse analyze(@RequestBody(required = false) String pomXml) {
        return analysisService.analyze(pomXml);
    }
}