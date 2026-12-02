package com.ibm.remediation.model;

import java.util.ArrayList;
import java.util.List;

public class RemediationPlan {
    private String applicationId;
    private String repository;
    private List<VulnerabilityFinding> findings = new ArrayList<>();
    private List<DependencyUpgrade> upgrades = new ArrayList<>();

    public RemediationPlan() {}

    public RemediationPlan(String applicationId, String repository) {
        this.applicationId = applicationId;
        this.repository = repository;
    }

    public String getApplicationId() { return applicationId; }
    public void setApplicationId(String applicationId) { this.applicationId = applicationId; }

    public String getRepository() { return repository; }
    public void setRepository(String repository) { this.repository = repository; }

    public List<VulnerabilityFinding> getFindings() { return findings; }
    public void setFindings(List<VulnerabilityFinding> findings) { this.findings = findings; }

    public List<DependencyUpgrade> getUpgrades() { return upgrades; }
    public void setUpgrades(List<DependencyUpgrade> upgrades) { this.upgrades = upgrades; }

    @Override
    public String toString() {
        return "RemediationPlan[app=" + applicationId + ", repo=" + repository + ", upgrades=" + upgrades.size() + "]";
    }
}
