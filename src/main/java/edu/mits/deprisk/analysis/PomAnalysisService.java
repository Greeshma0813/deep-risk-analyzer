package edu.mits.deprisk.analysis;

import edu.mits.deprisk.analysis.AnalysisModels.AnalysisResponse;
import edu.mits.deprisk.analysis.AnalysisModels.Dependency;
import edu.mits.deprisk.analysis.AnalysisModels.Finding;
import org.springframework.stereotype.Service;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.StringReader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

@Service
public class PomAnalysisService {
    private static final String LOG4J_CORE = "org.apache.logging.log4j:log4j-core";
    private static final List<String> LIMITATIONS = List.of(
            "This prototype scans dependencies declared directly in the submitted pom.xml only.",
            "A matching version is a dependency risk signal; runtime reachability and exploit preconditions are not analyzed.",
            "The offline vulnerability catalog currently contains a demo rule for CVE-2021-44228 only.");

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
                .toList();

        return new AnalysisResponse(projectName, dependencies.size(), findings.size(), dependencies, findings, LIMITATIONS);
    }

    private Document parseXml(String pomXml) {
        if (pomXml == null || pomXml.isBlank()) {
            throw new IllegalArgumentException("Request body must contain a Maven pom.xml document.");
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
                "VERSION_MATCH_ONLY");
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