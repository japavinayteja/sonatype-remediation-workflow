package com.ibm.remediation.model;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public class DependencyGraph {
    private DependencyNode root;
    private Map<String, String> properties = new HashMap<>();
    private List<ArtifactCoordinates> directDependencies = new ArrayList<>();
    private List<ArtifactCoordinates> managedDependencies = new ArrayList<>();

    public DependencyGraph() {}

    public DependencyGraph(DependencyNode root) {
        this.root = root;
    }

    public DependencyNode getRoot() { return root; }
    public void setRoot(DependencyNode root) { this.root = root; }

    public Map<String, String> getProperties() { return properties; }
    public void setProperties(Map<String, String> properties) { this.properties = properties; }

    public List<ArtifactCoordinates> getDirectDependencies() { return directDependencies; }
    public void setDirectDependencies(List<ArtifactCoordinates> directDependencies) { this.directDependencies = directDependencies; }

    public List<ArtifactCoordinates> getManagedDependencies() { return managedDependencies; }
    public void setManagedDependencies(List<ArtifactCoordinates> managedDependencies) { this.managedDependencies = managedDependencies; }

    public List<String> findPathTo(String groupId, String artifactId) {
        List<String> path = new ArrayList<>();
        if (root != null) {
            if (findPathRecursive(root, groupId, artifactId, path)) {
                return path;
            }
        }
        return new ArrayList<>();
    }

    private boolean findPathRecursive(DependencyNode current, String groupId, String artifactId, List<String> path) {
        path.add(current.getCoords());
        if (current.getGroupId().equals(groupId) && current.getArtifactId().equals(artifactId)) {
            return true;
        }
        for (DependencyNode child : current.getChildren()) {
            if (findPathRecursive(child, groupId, artifactId, path)) {
                return true;
            }
        }
        path.remove(path.size() - 1);
        return false;
    }
}
