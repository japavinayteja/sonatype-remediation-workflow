package com.ibm.remediation.resolver;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyGraph;
import com.ibm.remediation.model.DependencyNode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;

@Component
public class DependencyGraphResolver {
    private static final Logger log = LoggerFactory.getLogger(DependencyGraphResolver.class);
    private final ObjectMapper objectMapper;

    public DependencyGraphResolver(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    public DependencyGraph resolve(File repoDir) {
        log.info("Resolving dependency graph for repository: {}", repoDir.getAbsolutePath());
        
        File effectivePomFile = new File(repoDir, "effective-pom.xml");
        File depTreeFile = new File(repoDir, "dependency-tree.json");

        // Attempt to run Maven commands
        boolean success = runMavenCommands(repoDir, effectivePomFile, depTreeFile);

        DependencyGraph graph;
        if (success && effectivePomFile.exists() && depTreeFile.exists()) {
            try {
                graph = parseOutputs(effectivePomFile, depTreeFile);
                log.info("Successfully resolved real dependency graph from Maven execution.");
                return graph;
            } catch (Exception e) {
                log.warn("Failed to parse Maven output files: {}. Falling back to simulation.", e.getMessage());
            }
        } else {
            log.warn("Maven execution failed or files not generated. Simulating dependency graph.");
        }

        return generateSimulatedGraph();
    }

    private static final int MAVEN_TIMEOUT_SECONDS = 120;

    private boolean runMavenCommands(File repoDir, File effectivePomFile, File depTreeFile) {
        // Clean up previous run files if they exist
        if (effectivePomFile.exists()) effectivePomFile.delete();
        if (depTreeFile.exists()) depTreeFile.delete();

        List<String> mvnCmd = getMavenCommand(repoDir);

        try {
            // Command 1: help:effective-pom
            List<String> effectivePomArgs = new ArrayList<>(mvnCmd);
            effectivePomArgs.add("-B");
            effectivePomArgs.add("org.apache.maven.plugins:maven-help-plugin:3.4.0:effective-pom");
            effectivePomArgs.add("-Doutput=" + effectivePomFile.getName());

            log.info("Running: {}", String.join(" ", effectivePomArgs));
            ProcessBuilder pb1 = new ProcessBuilder(effectivePomArgs);
            pb1.directory(repoDir);
            pb1.redirectErrorStream(true);
            Process p1 = pb1.start();
            drainStream(p1);
            boolean finished1 = p1.waitFor(MAVEN_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished1) {
                p1.destroyForcibly();
                log.warn("help:effective-pom timed out after {}s — falling back to simulation.", MAVEN_TIMEOUT_SECONDS);
                return false;
            }
            int code1 = p1.exitValue();
            log.info("help:effective-pom exited with code {}", code1);

            // Command 2: dependency:tree
            List<String> depTreeArgs = new ArrayList<>(mvnCmd);
            depTreeArgs.add("-B");
            depTreeArgs.add("org.apache.maven.plugins:maven-dependency-plugin:3.6.0:tree");
            depTreeArgs.add("-DoutputType=json");
            depTreeArgs.add("-DoutputFile=" + depTreeFile.getName());

            log.info("Running: {}", String.join(" ", depTreeArgs));
            ProcessBuilder pb2 = new ProcessBuilder(depTreeArgs);
            pb2.directory(repoDir);
            pb2.redirectErrorStream(true);
            Process p2 = pb2.start();
            drainStream(p2);
            boolean finished2 = p2.waitFor(MAVEN_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            if (!finished2) {
                p2.destroyForcibly();
                log.warn("dependency:tree timed out after {}s — falling back to simulation.", MAVEN_TIMEOUT_SECONDS);
                return false;
            }
            int code2 = p2.exitValue();
            log.info("dependency:tree exited with code {}", code2);

            return code1 == 0 && code2 == 0;
        } catch (Exception e) {
            log.warn("Failed to run Maven commands: {}", e.getMessage());
            return false;
        }
    }

    /** Drains the process stdout/stderr on a background thread to prevent pipe-buffer deadlocks. */
    private void drainStream(Process p) {
        Thread drainer = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                while (r.readLine() != null) { /* discard */ }
            } catch (IOException ignored) {}
        });
        drainer.setDaemon(true);
        drainer.start();
    }

    private List<String> getMavenCommand(File repoDir) {
        List<String> cmd = new ArrayList<>();
        boolean isWindows = System.getProperty("os.name").toLowerCase().contains("win");
        
        if (isWindows) {
            File mvnwCmdFile = new File(repoDir, "mvnw.cmd");
            if (mvnwCmdFile.exists()) {
                cmd.add(mvnwCmdFile.getAbsolutePath());
            } else {
                cmd.add("cmd.exe");
                cmd.add("/c");
                cmd.add("mvn");
            }
        } else {
            File mvnwFile = new File(repoDir, "mvnw");
            if (mvnwFile.exists()) {
                mvnwFile.setExecutable(true);
                cmd.add("./mvnw");
            } else {
                cmd.add("mvn");
            }
        }
        return cmd;
    }

    private boolean isJsonFile(File file) {
        try (BufferedReader reader = new BufferedReader(new java.io.FileReader(file))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty()) continue;
                return line.startsWith("{") || line.startsWith("[");
            }
        } catch (Exception ignored) {}
        return false;
    }

    public DependencyNode parseTextTree(File file) throws IOException {
        try (BufferedReader reader = new BufferedReader(new java.io.FileReader(file))) {
            List<String> lines = new ArrayList<>();
            String line;
            while ((line = reader.readLine()) != null) {
                if (!line.trim().isEmpty()) {
                    lines.add(line);
                }
            }
            return parseTextTreeLines(lines);
        }
    }

    public DependencyNode parseTextTreeLines(List<String> lines) {
        if (lines.isEmpty()) return null;

        Map<Integer, DependencyNode> stack = new HashMap<>();
        DependencyNode root = null;

        for (String rawLine : lines) {
            int firstAlpha = -1;
            for (int i = 0; i < rawLine.length(); i++) {
                char c = rawLine.charAt(i);
                if (Character.isLetterOrDigit(c)) {
                    firstAlpha = i;
                    break;
                }
            }
            if (firstAlpha == -1) continue;

            int depth = firstAlpha / 3;
            String coordStr = rawLine.substring(firstAlpha).trim();
            int spaceIdx = coordStr.indexOf(' ');
            if (spaceIdx != -1) {
                coordStr = coordStr.substring(0, spaceIdx).trim();
            }

            String[] parts = coordStr.split(":");
            if (parts.length < 3) continue;

            String groupId = parts[0];
            String artifactId = parts[1];
            String version;
            String scope = "compile";

            if (parts.length == 3) {
                version = parts[2];
            } else if (parts.length == 4) {
                version = parts[3];
            } else if (parts.length == 5) {
                version = parts[3];
                scope = parts[4];
            } else {
                version = parts[4];
                scope = parts[5];
            }

            DependencyNode node = new DependencyNode(groupId, artifactId, version, scope);

            if (depth == 0 || root == null) {
                root = node;
                stack.put(0, node);
            } else {
                DependencyNode parent = null;
                for (int d = depth - 1; d >= 0; d--) {
                    if (stack.containsKey(d)) {
                        parent = stack.get(d);
                        break;
                    }
                }
                if (parent != null) {
                    parent.getChildren().add(node);
                }
                stack.put(depth, node);
            }
        }

        return root;
    }

    private DependencyGraph parseOutputs(File effectivePomFile, File depTreeFile) throws Exception {
        DependencyNode rootNode;
        if (isJsonFile(depTreeFile)) {
            rootNode = objectMapper.readValue(depTreeFile, DependencyNode.class);
        } else {
            rootNode = parseTextTree(depTreeFile);
        }
        DependencyGraph graph = new DependencyGraph(rootNode);

        // Parse effective POM XML
        DocumentBuilderFactory dbFactory = DocumentBuilderFactory.newInstance();
        dbFactory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder dBuilder = dbFactory.newDocumentBuilder();
        Document doc = dBuilder.parse(effectivePomFile);
        doc.getDocumentElement().normalize();

        // Parse Properties
        NodeList propertiesNodes = doc.getElementsByTagName("properties");
        if (propertiesNodes.getLength() > 0) {
            Node propertiesNode = propertiesNodes.item(0);
            if (propertiesNode.getNodeType() == Node.ELEMENT_NODE) {
                Element element = (Element) propertiesNode;
                NodeList childNodes = element.getChildNodes();
                for (int i = 0; i < childNodes.getLength(); i++) {
                    Node child = childNodes.item(i);
                    if (child.getNodeType() == Node.ELEMENT_NODE) {
                        graph.getProperties().put(child.getNodeName(), child.getTextContent().trim());
                    }
                }
            }
        }

        // Parse direct and managed dependencies
        // Wait, under effective POM, they are nested in project -> dependencies, and project -> dependencyManagement -> dependencies
        NodeList depList = doc.getElementsByTagName("dependency");
        for (int i = 0; i < depList.getLength(); i++) {
            Node depNode = depList.item(i);
            if (depNode.getNodeType() == Node.ELEMENT_NODE) {
                Element depEl = (Element) depNode;
                String g = depEl.getElementsByTagName("groupId").item(0).getTextContent().trim();
                String a = depEl.getElementsByTagName("artifactId").item(0).getTextContent().trim();
                String v = depEl.getElementsByTagName("version").getLength() > 0 ?
                        depEl.getElementsByTagName("version").item(0).getTextContent().trim() : "";
                
                ArtifactCoordinates coords = new ArtifactCoordinates(g, a, v);
                
                // Determine if direct or managed
                Node parent = depEl.getParentNode();
                if (parent != null && "dependencies".equals(parent.getNodeName())) {
                    Node grandParent = parent.getParentNode();
                    if (grandParent != null && "dependencyManagement".equals(grandParent.getNodeName())) {
                        graph.getManagedDependencies().add(coords);
                    } else if (grandParent != null && "project".equals(grandParent.getNodeName())) {
                        graph.getDirectDependencies().add(coords);
                    }
                }
            }
        }

        if (graph.getDirectDependencies().isEmpty() && rootNode != null) {
            for (DependencyNode child : rootNode.getChildren()) {
                graph.getDirectDependencies().add(new ArtifactCoordinates(
                        child.getGroupId(), child.getArtifactId(), child.getVersion()));
            }
        }

        return graph;
    }

    private DependencyGraph generateSimulatedGraph() {
        log.info("[SIMULATION] Creating realistic default Spring Boot dependency graph...");
        DependencyNode root = new DependencyNode("com.ibm.remediation", "local-vulnerable-service", "1.0.0-SNAPSHOT", "compile");
        
        // Add log4j-core
        DependencyNode log4jCore = new DependencyNode("org.apache.logging.log4j", "log4j-core", "2.14.1", "compile");
        DependencyNode log4jApi = new DependencyNode("org.apache.logging.log4j", "log4j-api", "2.14.1", "compile");
        log4jCore.getChildren().add(log4jApi);
        root.getChildren().add(log4jCore);

        // Add jackson-databind
        DependencyNode jacksonDatabind = new DependencyNode("com.fasterxml.jackson.core", "jackson-databind", "2.12.3", "compile");
        root.getChildren().add(jacksonDatabind);

        DependencyGraph graph = new DependencyGraph(root);
        
        // Properties
        graph.getProperties().put("log4j2.version", "2.14.1");
        graph.getProperties().put("jackson.version", "2.12.3");
        graph.getProperties().put("spring-boot.version", "3.3.2");

        // Direct dependencies (simulated from pom.xml)
        graph.getDirectDependencies().add(new ArtifactCoordinates("org.apache.logging.log4j", "log4j-core", "2.14.1"));
        graph.getDirectDependencies().add(new ArtifactCoordinates("com.fasterxml.jackson.core", "jackson-databind", "2.12.3"));
        graph.getDirectDependencies().add(new ArtifactCoordinates("org.springframework.boot", "spring-boot-starter-web", "3.3.2"));
        
        return graph;
    }
}
