package com.ibm.remediation.model;

import java.util.ArrayList;
import java.util.List;

public class DependencyUpgrade {
    private ArtifactCoordinates originalComponent;
    private ArtifactCoordinates targetComponent;
    private OwnershipClassification ownership;
    private String chosenStrategy;
    private String targetVersion;
    private String propertyName; // Used if ownership == DIRECT_PROPERTY
    private List<String> dependencyPath = new ArrayList<>();
    private String status = "PENDING"; // PENDING, APPLIED, PASSED, FAILED, SKIPPED, NEEDS_HUMAN, NO_CANDIDATE
    private String failureExplanation;
    private String buildLog;
    private String testLog;
    private String scanResults;
    private String diffSummary;
    private String prUrl;

    public DependencyUpgrade() {}

    public DependencyUpgrade(ArtifactCoordinates originalComponent, ArtifactCoordinates targetComponent, OwnershipClassification ownership, String chosenStrategy, String targetVersion) {
        this.originalComponent = originalComponent;
        this.targetComponent = targetComponent;
        this.ownership = ownership;
        this.chosenStrategy = chosenStrategy;
        this.targetVersion = targetVersion;
    }

    // Getters and Setters
    public ArtifactCoordinates getOriginalComponent() { return originalComponent; }
    public void setOriginalComponent(ArtifactCoordinates originalComponent) { this.originalComponent = originalComponent; }

    public ArtifactCoordinates getTargetComponent() { return targetComponent; }
    public void setTargetComponent(ArtifactCoordinates targetComponent) { this.targetComponent = targetComponent; }

    public OwnershipClassification getOwnership() { return ownership; }
    public void setOwnership(OwnershipClassification ownership) { this.ownership = ownership; }

    public String getChosenStrategy() { return chosenStrategy; }
    public void setChosenStrategy(String chosenStrategy) { this.chosenStrategy = chosenStrategy; }

    public String getTargetVersion() { return targetVersion; }
    public void setTargetVersion(String targetVersion) { this.targetVersion = targetVersion; }

    public String getPropertyName() { return propertyName; }
    public void setPropertyName(String propertyName) { this.propertyName = propertyName; }

    public List<String> getDependencyPath() { return dependencyPath; }
    public void setDependencyPath(List<String> dependencyPath) { this.dependencyPath = dependencyPath; }

    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }

    public String getFailureExplanation() { return failureExplanation; }
    public void setFailureExplanation(String failureExplanation) { this.failureExplanation = failureExplanation; }

    public String getBuildLog() { return buildLog; }
    public void setBuildLog(String buildLog) { this.buildLog = buildLog; }

    public String getTestLog() { return testLog; }
    public void setTestLog(String testLog) { this.testLog = testLog; }

    public String getScanResults() { return scanResults; }
    public void setScanResults(String scanResults) { this.scanResults = scanResults; }

    public String getDiffSummary() { return diffSummary; }
    public void setDiffSummary(String diffSummary) { this.diffSummary = diffSummary; }

    public String getPrUrl() { return prUrl; }
    public void setPrUrl(String prUrl) { this.prUrl = prUrl; }

    public String getDeduplicationKey(String repository) {
        String family = originalComponent.getGroupId() + ":" + originalComponent.getArtifactId();
        return repository + "/" + family + "/" + targetVersion;
    }

    @Override
    public String toString() {
        return "Upgrade[" + originalComponent + " -> " + targetVersion + " (" + ownership + ") - " + status + "]";
    }
}
