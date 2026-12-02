package com.ibm.remediation.classifier;

import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyGraph;
import com.ibm.remediation.model.DependencyNode;
import com.ibm.remediation.model.OwnershipClassification;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;

@Component
public class OwnershipClassifier {
    private static final Logger log = LoggerFactory.getLogger(OwnershipClassifier.class);

    public OwnershipClassification classify(File pomFile, DependencyGraph graph, ArtifactCoordinates vuln, StringBuilder propertyNameOut) {
        log.info("Classifying ownership of vulnerable component: {}", vuln);

        // 1. Check if it's transitive
        boolean isDirectInTree = isDirectDependencyInTree(graph, vuln.getGroupId(), vuln.getArtifactId());
        
        // Let's parse local pom.xml to see if and how it's defined locally
        LocalDependencyDeclaration localDecl = findLocalDeclaration(pomFile, vuln.getGroupId(), vuln.getArtifactId());

        if (localDecl == null) {
            // Not declared in local pom.xml at all
            if (!isDirectInTree) {
                log.info("Component {} is TRANSITIVE (not in local pom, not direct in tree)", vuln);
                return OwnershipClassification.TRANSITIVE;
            } else {
                // Direct in tree, but not in local pom.xml. Must be inherited from parent or BOM.
                return classifyManaged(pomFile, vuln);
            }
        }

        // Declared locally in pom.xml!
        if (localDecl.version == null || localDecl.version.isEmpty()) {
            String matchingProp = findMatchingLocalProperty(pomFile, vuln);
            if (matchingProp != null) {
                propertyNameOut.append(matchingProp);
                log.info("Component {} version is defined via local property: {}", vuln, matchingProp);
                return OwnershipClassification.DIRECT_PROPERTY;
            }
            // Locally declared but has no version and no matching property -> it is managed!
            log.info("Component {} is declared locally but has no version. It is managed.", vuln);
            return classifyManaged(pomFile, vuln);
        }

        // Has version tag in local declaration!
        if (localDecl.version.startsWith("${") && localDecl.version.endsWith("}")) {
            String propName = localDecl.version.substring(2, localDecl.version.length() - 1);
            propertyNameOut.append(propName);
            log.info("Component {} version is defined via property: {}", vuln, propName);
            return OwnershipClassification.DIRECT_PROPERTY;
        }

        log.info("Component {} version is defined as DIRECT_LITERAL: {}", vuln, localDecl.version);
        return OwnershipClassification.DIRECT_LITERAL;
    }

    private boolean isDirectDependencyInTree(DependencyGraph graph, String g, String a) {
        if (graph == null || graph.getRoot() == null) return false;
        for (DependencyNode child : graph.getRoot().getChildren()) {
            if (child.getGroupId().equals(g) && child.getArtifactId().equals(a)) {
                return true;
            }
        }
        return false;
    }

    private OwnershipClassification classifyManaged(File pomFile, ArtifactCoordinates vuln) {
        try {
            Document doc = parseXml(pomFile);
            
            // Check if there is a Spring Boot parent
            NodeList parentNodes = doc.getElementsByTagName("parent");
            if (parentNodes.getLength() > 0) {
                Element parentEl = (Element) parentNodes.item(0);
                String parentG = parentEl.getElementsByTagName("groupId").item(0).getTextContent().trim();
                String parentA = parentEl.getElementsByTagName("artifactId").item(0).getTextContent().trim();
                if ("org.springframework.boot".equals(parentG) && "spring-boot-starter-parent".equals(parentA)) {
                    log.info("Component {} version is managed by SPRING_BOOT_MANAGED parent", vuln);
                    return OwnershipClassification.SPRING_BOOT_MANAGED;
                } else {
                    log.info("Component {} version is managed by CORPORATE_PARENT parent: {}:{}", vuln, parentG, parentA);
                    return OwnershipClassification.CORPORATE_PARENT;
                }
            }

            // Check if there is an imported BOM in dependencyManagement
            NodeList depMgtNodes = doc.getElementsByTagName("dependencyManagement");
            if (depMgtNodes.getLength() > 0) {
                Element depMgtEl = (Element) depMgtNodes.item(0);
                NodeList depList = depMgtEl.getElementsByTagName("dependency");
                for (int i = 0; i < depList.getLength(); i++) {
                    Element depEl = (Element) depList.item(i);
                    String scope = depEl.getElementsByTagName("scope").getLength() > 0 ?
                            depEl.getElementsByTagName("scope").item(0).getTextContent().trim() : "";
                    if ("import".equals(scope)) {
                        log.info("Component {} version is likely managed by IMPORTED_BOM", vuln);
                        return OwnershipClassification.IMPORTED_BOM;
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to parse local pom.xml for parent/BOM classification: {}", e.getMessage());
        }

        // Default fallback if we are unsure
        return OwnershipClassification.SPRING_BOOT_MANAGED;
    }

    private String findMatchingLocalProperty(File pomFile, ArtifactCoordinates vuln) {
        try {
            Document doc = parseXml(pomFile);
            NodeList propertiesNodes = doc.getElementsByTagName("properties");
            if (propertiesNodes.getLength() > 0) {
                Element propertiesEl = (Element) propertiesNodes.item(0);
                NodeList children = propertiesEl.getChildNodes();
                for (int i = 0; i < children.getLength(); i++) {
                    Node child = children.item(i);
                    if (child.getNodeType() == Node.ELEMENT_NODE) {
                        String propName = child.getNodeName().toLowerCase();
                        String propVal = child.getTextContent().trim();
                        String artShort = vuln.getArtifactId().replaceAll("[^a-zA-Z0-9]", "").toLowerCase();
                        String groupShort = vuln.getGroupId().substring(vuln.getGroupId().lastIndexOf('.') + 1).toLowerCase();
                        if (propName.contains(artShort) || propName.contains(groupShort) || propName.contains("log4j")) {
                            if (propVal.equals(vuln.getVersion()) || propName.endsWith(".version")) {
                                return child.getNodeName();
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to search properties in pom.xml: {}", e.getMessage());
        }
        return null;
    }

    private Document parseXml(File file) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(file);
    }

    private LocalDependencyDeclaration findLocalDeclaration(File pomFile, String g, String a) {
        try {
            Document doc = parseXml(pomFile);
            NodeList dependencies = doc.getElementsByTagName("dependency");
            for (int i = 0; i < dependencies.getLength(); i++) {
                Node node = dependencies.item(i);
                if (node.getNodeType() == Node.ELEMENT_NODE) {
                    Element el = (Element) node;
                    
                    // Filter out elements under dependencyManagement to only look at direct dependencies
                    Node parent = el.getParentNode();
                    if (parent != null && "dependencies".equals(parent.getNodeName())) {
                        Node grandParent = parent.getParentNode();
                        if (grandParent != null && "dependencyManagement".equals(grandParent.getNodeName())) {
                            continue; // Skip dependencyManagement
                        }
                    }

                    String groupId = el.getElementsByTagName("groupId").item(0).getTextContent().trim();
                    String artifactId = el.getElementsByTagName("artifactId").item(0).getTextContent().trim();
                    if (groupId.equals(g) && artifactId.equals(a)) {
                        String version = null;
                        NodeList versionNodes = el.getElementsByTagName("version");
                        if (versionNodes.getLength() > 0) {
                            version = versionNodes.item(0).getTextContent().trim();
                        }
                        return new LocalDependencyDeclaration(groupId, artifactId, version);
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to parse local pom.xml to search for declaration {}:{}: {}", g, a, e.getMessage());
        }
        return null;
    }

    private static class LocalDependencyDeclaration {
        String groupId;
        String artifactId;
        String version;

        LocalDependencyDeclaration(String groupId, String artifactId, String version) {
            this.groupId = groupId;
            this.artifactId = artifactId;
            this.version = version;
        }
    }
}
