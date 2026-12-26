package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import edu.mits.deprisk.analysis.AnalysisModels.Dependency;
import edu.mits.deprisk.analysis.AnalysisModels.Finding;
import edu.mits.deprisk.analysis.AnalysisModels.RiskAssessment;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.StringReader;
import java.util.Locale;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Locale;

@Service
public class PomAnalysisService {
    private static final String LOG4J_CORE = "org.apache.logging.log4j:log4j-core";
    private static final String OSV_FIXTURE = "advisories/maven-osv-fixture.json";
    private static final List<String> LIMITATIONS = List.of(
            "This prototype scans dependencies declared directly in the submitted pom.xml only.",
            "A matching version is a dependency risk signal; runtime reachability and exploit preconditions are not analyzed.",
            "The offline vulnerability catalog contains the local Maven OSV fixture and a demo rule for CVE-2021-44228.");

    private final List<JsonNode> osvAdvisories;

    public PomAnalysisService() {
        osvAdvisories = loadOsvAdvisories();
    }

    public AnalysisResponse analyze(String pomXml) {
        Document document = parseXml(pomXml);
        Element project = document.getDocumentElement();
        Map<String, String> properties = readProperties(project);
        String projectName = value(project, "artifactId", properties);
        if (projectName.isBlank()) {
            projectName = "unnamed-maven-project";
        }

        List<Dependency> dependencies = readDependencies(project, properties);
        List<Finding> findings = dependencies.stream()
                .filter(this::isLog4ShellAffected)
                .map(this::log4ShellFinding)
                .collect(java.util.stream.Collectors.toCollection(ArrayList::new));
        for (Dependency dependency : dependencies) {
            osvAdvisories.stream()
                    .map(advisory -> osvFinding(advisory, dependency))
                    .filter(java.util.Objects::nonNull)
                    .filter(finding -> findings.stream().noneMatch(existing ->
                            existing.dependency().equals(finding.dependency())
                                    && (existing.cve().equals(finding.cve()) || advisoryAliasesContain(osvAdvisories, finding.cve(), existing.cve()))))
                    .forEach(findings::add);
        }

        return new AnalysisResponse(projectName, dependencies.size(), findings.size(), dependencies, findings, LIMITATIONS);
    }

    private List<JsonNode> loadOsvAdvisories() {
        try {
            JsonNode root = new ObjectMapper().readTree(new ClassPathResource(OSV_FIXTURE).getInputStream());
            JsonNode advisories = root.has("vulns") ? root.get("vulns") : root.get("advisories");
            if (advisories == null || !advisories.isArray()) {
                return List.of();
            }
            List<JsonNode> result = new ArrayList<>();
            for (JsonNode advisory : advisories) {
                result.add(advisory);
            }
            return result;
        } catch (Exception exception) {
            throw new IllegalStateException("Could not load offline Maven OSV fixture.", exception);
        }
    }

    private Finding osvFinding(JsonNode advisory, Dependency dependency) {
        for (JsonNode affected : advisory.path("affected")) {
            JsonNode packageNode = affected.path("package");
            if (!"maven".equalsIgnoreCase(packageNode.path("ecosystem").asText())
                    || !normalizeCoordinate(packageNode.path("name").asText()).equals(
                            normalizeCoordinate(dependency.groupId() + ":" + dependency.artifactId()))) {
                continue;
            }
            if (matchesAffected(advisory, affected, dependency.version())) {
                String id = advisory.path("id").asText("");
                String cve = firstCve(advisory).orElse(id);
                String fixed = fixedVersions(affected);
                String affectedRange = fixed.isBlank() ? "Affected OSV version range" : "Introduced versions through < " + fixed;
                return new Finding(
                        cve,
                        normalizeSeverity(advisory),
                        dependency.coordinate(),
                        affectedRange,
                        advisory.path("summary").asText(advisory.path("details").asText("Offline OSV advisory match.")),
                        fixed.isBlank() ? "Upgrade to a fixed version and rescan." : "Upgrade to " + fixed + " or later and rescan.",
                        "VERSION_MATCH_ONLY",
                        calculateRisk(normalizeSeverity(advisory), fixed));
            }
        }
        return null;
    }

    private boolean matchesAffected(JsonNode advisory, JsonNode affected, String dependencyVersion) {
        for (JsonNode version : affected.path("versions")) {
            if (normalizeVersion(version.asText()).equals(normalizeVersion(dependencyVersion))) {
                return true;
            }
        }
        for (JsonNode range : affected.path("ranges")) {
            if (!"ECOSYSTEM".equalsIgnoreCase(range.path("type").asText())
                    && !"SEMVER".equalsIgnoreCase(range.path("type").asText())) {
                continue;
            }
            boolean affectedRange = false;
            for (JsonNode event : range.path("events")) {
                if (event.has("introduced")) {
                    String introduced = event.get("introduced").asText();
                    affectedRange = "0".equals(introduced) || compareVersions(dependencyVersion, introduced) >= 0;
                } else if (affectedRange && event.has("fixed")
                        && compareVersions(dependencyVersion, event.get("fixed").asText()) >= 0) {
                    affectedRange = false;
                } else if (affectedRange && event.has("last_affected")
                        && compareVersions(dependencyVersion, event.get("last_affected").asText()) > 0) {
                    affectedRange = false;
                }
            }
            if (affectedRange) {
                return true;
            }
        }
        return false;
    }

    private String fixedVersions(JsonNode affected) {
        List<String> fixed = new ArrayList<>();
        for (JsonNode range : affected.path("ranges")) {
            for (JsonNode event : range.path("events")) {
                if (event.has("fixed")) {
                    fixed.add(event.get("fixed").asText());
                }
            }
        }
        return fixed.isEmpty() ? "" : String.join(", ", fixed);
    }

    private java.util.Optional<String> firstCve(JsonNode advisory) {
        for (JsonNode alias : advisory.path("aliases")) {
            if (alias.asText().startsWith("CVE-")) {
                return java.util.Optional.of(alias.asText());
            }
        }
        return java.util.Optional.empty();
    }

    private boolean advisoryAliasesContain(List<JsonNode> advisories, String findingCve, String existingCve) {
        if (findingCve.equals(existingCve)) {
            return true;
        }
        for (JsonNode advisory : advisories) {
            if (advisory.path("id").asText().equals(findingCve) || advisory.path("id").asText().equals(existingCve)) {
                for (JsonNode alias : advisory.path("aliases")) {
                    if (alias.asText().equals(findingCve) || alias.asText().equals(existingCve)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private String normalizeSeverity(JsonNode advisory) {
        String severity = advisory.path("database_specific").path("severity").asText("");
        if (severity.isBlank() && advisory.path("severity").isArray() && !advisory.path("severity").isEmpty()) {
            severity = advisory.path("severity").get(0).path("type").asText("");
        }
        return switch (severity.toUpperCase(Locale.ROOT)) {
            case "CRITICAL" -> "CRITICAL";
            case "HIGH" -> "HIGH";
            case "MODERATE", "MEDIUM" -> "MEDIUM";
            case "LOW" -> "LOW";
            default -> "UNKNOWN";
        };
    }

    private String normalizeCoordinate(String coordinate) {
        return coordinate == null ? "" : coordinate.trim().replaceAll("\\s*:\\s*", ":");
    }

    private String normalizeVersion(String version) {
        String normalized = version == null ? "" : version.trim();
        if (normalized.startsWith("v") && normalized.length() > 1) {
            normalized = normalized.substring(1);
        }
        return normalized;
    }

    private int compareVersions(String left, String right) {
        String[] leftParts = normalizeVersion(left).split("[\\.\\-_+]");
        String[] rightParts = normalizeVersion(right).split("[\\.\\-_+]");
        int length = Math.max(leftParts.length, rightParts.length);
        for (int i = 0; i < length; i++) {
            String l = i < leftParts.length ? leftParts[i] : "0";
            String r = i < rightParts.length ? rightParts[i] : "0";
            boolean ln = l.matches("\\d+");
            boolean rn = r.matches("\\d+");
            int comparison;
            if (ln && rn) {
                comparison = new java.math.BigInteger(l).compareTo(new java.math.BigInteger(r));
            } else {
                comparison = l.compareToIgnoreCase(r);
            }
            if (comparison != 0) {
                return comparison;
            }
        }
        return 0;
    }

    private Document parseXml(String pomXml) {
        if (pomXml == null || pomXml.isBlank()) {
            throw new IllegalArgumentException("Request body must contain a Maven pom.xml document.");
        }
        if (pomXml.toLowerCase(Locale.ROOT).contains("<!doctype")) {
            throw new IllegalArgumentException("DOCTYPE declarations are not allowed in pom.xml documents.");
        }

        try {
            DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
            factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
            factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
            factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            factory.setXIncludeAware(false);
            factory.setExpandEntityReferences(false);
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
            Document document = factory.newDocumentBuilder().parse(new InputSource(new StringReader(pomXml)));
            if (!"project".equals(localName(document.getDocumentElement()))) {
                throw new IllegalArgumentException("XML root element must be <project>.");
            }
            return document;
        } catch (IllegalArgumentException exception) {
            throw exception;
        } catch (SAXParseException exception) {
            throw new IllegalArgumentException("Submitted pom.xml is malformed or is not well-formed XML.", exception);
        } catch (Exception exception) {
            throw new IllegalArgumentException("Could not parse the submitted pom.xml.", exception);
        }
    }

    private Map<String, String> readProperties(Element project) {
        Map<String, String> properties = new HashMap<>();
        Element propertyElement = firstChild(project, "properties");
        if (propertyElement != null) {
            for (Element child : children(propertyElement)) {
                properties.put(localName(child), child.getTextContent().trim());
            }
        }
        properties.putIfAbsent("project.version", text(project, "version"));
        properties.putIfAbsent("pom.version", text(project, "version"));
        properties.putIfAbsent("project.groupId", text(project, "groupId"));
        properties.putIfAbsent("pom.groupId", text(project, "groupId"));
        return properties;
    }

    private List<Dependency> readDependencies(Element project, Map<String, String> properties) {
        List<Dependency> dependencies = new ArrayList<>();
        Element dependencyContainer = firstChild(project, "dependencies");
        if (dependencyContainer == null) {
            return dependencies;
        }

        for (Element dependency : children(dependencyContainer)) {
            if (!"dependency".equals(localName(dependency))) {
                continue;
            }
            String groupId = value(dependency, "groupId", properties);
            String artifactId = value(dependency, "artifactId", properties);
            String version = value(dependency, "version", properties);
            String scope = value(dependency, "scope", properties);
            if (groupId.isBlank() || artifactId.isBlank() || version.isBlank()) {
                continue;
            }
            dependencies.add(new Dependency(groupId, artifactId, version, scope.isBlank() ? "compile" : scope));
        }
        return dependencies;
    }

    private boolean isLog4ShellAffected(Dependency dependency) {
        if (!(dependency.groupId() + ":" + dependency.artifactId()).equals(LOG4J_CORE)) {
            return false;
        }
        String version = dependency.version();
        if (version.startsWith("${")) {
            return false;
        }
        if (version.startsWith("2.0-beta")) {
            try {
                return Integer.parseInt(version.substring("2.0-beta".length())) >= 9;
            } catch (NumberFormatException exception) {
                return false;
            }
        }
        String[] parts = version.split("[.-]", 4);
        try {
            if (parts.length < 3 || Integer.parseInt(parts[0]) != 2) {
                return false;
            }
            int minor = Integer.parseInt(parts[1]);
            int patch = Integer.parseInt(parts[2].replaceFirst("[^0-9].*$", ""));
            return minor < 14 || (minor == 14 && patch <= 1);
        } catch (NumberFormatException exception) {
            return false;
        }
    }

    private Finding log4ShellFinding(Dependency dependency) {
        return new Finding(
                "CVE-2021-44228",
                "CRITICAL",
                dependency.coordinate(),
                "Apache Log4j 2.0-beta9 through 2.14.1",
                "The declared log4j-core version falls in the demo rule's affected range. This is version matching, not proof that an exploitable code path exists.",
                "Upgrade to Log4j 2.17.1 or later to remediate this CVE, then verify compatibility and rescan.",
                "VERSION_MATCH_ONLY",
                calculateRisk("CRITICAL", "2.17.1"));
    }

    private RiskAssessment calculateRisk(String severity, String fixedVersion) {
        double advisorySeverity = switch (severity.toUpperCase()) {
            case "CRITICAL" -> 1.0;
            case "HIGH" -> 0.75;
            case "MEDIUM", "MODERATE" -> 0.5;
            case "LOW" -> 0.25;
            default -> 0.1;
        };
        double reachabilityConfidence = 0.0;
        double semanticConstraintMatch = 0.0;
        double dependencyExposure = 0.6;
        double sourceRuntimeExposure = 0.0;
        double fixAvailability = fixedVersion == null || fixedVersion.isBlank() ? 0.0 : 0.8;
        double evidenceConfidence = 0.55;
        double rawRisk = 0.30 * advisorySeverity
                + 0.25 * reachabilityConfidence
                + 0.15 * semanticConstraintMatch
                + 0.10 * dependencyExposure
                + 0.10 * sourceRuntimeExposure
                + 0.10 * fixAvailability;
        double finalRisk = rawRisk * evidenceConfidence;
        String level = finalRisk < 0.40 ? "LOW" : finalRisk < 0.70 ? "MEDIUM" : finalRisk < 0.90 ? "HIGH" : "CRITICAL";
        return new RiskAssessment(advisorySeverity, reachabilityConfidence, semanticConstraintMatch,
                dependencyExposure, sourceRuntimeExposure, fixAvailability, evidenceConfidence,
                round(rawRisk), round(finalRisk), level, "UNKNOWN",
                List.of("Advisory severity and dependency match are evidence-backed.",
                        "Reachability and semantic constraints are not implemented for this finding."),
                List.of("bounded call/API reachability evidence",
                        "semantic constraint match",
                        "source/runtime exposure",
                        "validated fix evidence"));
    }

    private double round(double value) {
        return Math.round(value * 1000.0) / 1000.0;
    }

    private String value(Element parent, String name, Map<String, String> properties) {
        String result = text(parent, name);
        for (int attempt = 0; attempt < 5 && result.contains("${"); attempt++) {
            int start = result.indexOf("${");
            int end = result.indexOf('}', start);
            if (end < 0) {
                break;
            }
            String property = result.substring(start + 2, end);
            String replacement = properties.get(property);
            if (replacement == null) {
                break;
            }
            result = result.substring(0, start) + replacement + result.substring(end + 1);
        }
        return result;
    }

    private String text(Element parent, String name) {
        Element child = firstChild(parent, name);
        return child == null ? "" : child.getTextContent().trim();
    }

    private Element firstChild(Element parent, String name) {
        for (Element child : children(parent)) {
            if (name.equals(localName(child))) {
                return child;
            }
        }
        return null;
    }

    private List<Element> children(Element parent) {
        List<Element> result = new ArrayList<>();
        NodeList nodes = parent.getChildNodes();
        for (int index = 0; index < nodes.getLength(); index++) {
            Node node = nodes.item(index);
            if (node instanceof Element element) {
                result.add(element);
            }
        }
        return result;
    }

    private String localName(Element element) {
        return element.getLocalName() == null ? element.getTagName() : element.getLocalName();
    }
}