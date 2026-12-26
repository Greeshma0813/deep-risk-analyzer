package edu.mits.deprisk.analysis;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(AnalysisController.class)
@Import(PomAnalysisService.class)
class AnalysisControllerTest {
    @Autowired
    private MockMvc mockMvc;

    @Test
    void malformedPomReturnsBadRequestWithClearMessage() throws Exception {
        mockMvc.perform(post("/api/analyze")
                        .contentType(MediaType.APPLICATION_XML)
                        .content("<project><artifactId>broken</project>"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Invalid pom.xml"))
                .andExpect(jsonPath("$.message").value("Submitted pom.xml is malformed or is not well-formed XML."));
    }

    @Test
    void missingPomReturnsBadRequestWithClearMessage() throws Exception {
        mockMvc.perform(post("/api/analyze").contentType(MediaType.APPLICATION_XML))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("Invalid pom.xml"));
    }

    @Test
    void doctypeReturnsBadRequestWithClearMessage() throws Exception {
        mockMvc.perform(post("/api/analyze")
                        .contentType(MediaType.APPLICATION_XML)
                        .content("<!DOCTYPE project [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><project/>"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.message").value("DOCTYPE declarations are not allowed in pom.xml documents."));
    }
}
