package com.ibm.remediation.planner;

import com.ibm.remediation.model.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class RemediationPlanner {
    private static final Logger log = LoggerFactory.getLogger(RemediationPlanner.class);

    public static class Policy {
        private String maxUpgradeLevel = "minor"; // minor or patch
        private List<String> allowedGroupIds = new ArrayList<>();
        private int maxFilesChanged = 5;
        private int maxDependencyChangesPerPR = 1;
        private boolean allowBootOrBomUpgrade = false;

        public String getMaxUpgradeLevel() { return maxUpgradeLevel; }
        public void setMaxUpgradeLevel(String maxUpgradeLevel) { this.maxUpgradeLevel = maxUpgradeLevel; }

        public List<String> getAllowedGroupIds() { return allowedGroupIds; }
        public void setAllowedGroupIds(List<String> allowedGroupIds) { this.allowedGroupIds = allowedGroupIds; }

        public int getMaxFilesChanged() { return maxFilesChanged; }
        public void setMaxFilesChanged(int maxFilesChanged) { this.maxFilesChanged = maxFilesChanged; }

        public int getMaxDependencyChangesPerPR() { return maxDependencyChangesPerPR; }
        public void setMaxDependencyChangesPerPR(int maxDependencyChangesPerPR) { this.maxDependencyChangesPerPR = maxDependencyChangesPerPR; }

        public boolean isAllowBootOrBomUpgrade() { return allowBootOrBomUpgrade; }
        public void setAllowBootOrBomUpgrade(boolean allowBootOrBomUpgrade) { this.allowBootOrBomUpgrade = allowBootOrBomUpgrade; }
    }

    public RemediationPlan plan(String appId, File pomFile, DependencyGraph graph, List<VulnerabilityFinding> findings, List<DependencyUpgrade> rawCandidates, Policy policy) {
        log.info("Planning remediation for app: {} and policy maxLevel: {}", appId, policy.getMaxUpgradeLevel());
        RemediationPlan plan = new RemediationPlan(appId, pomFile.getParent());
        plan.setFindings(findings);

        java.util.Map<ArtifactCoordinates, List<VulnerabilityFinding>> byComponent = new java.util.LinkedHashMap<>();
        for (VulnerabilityFinding finding : findings) {
            byComponent.computeIfAbsent(finding.getComponent(), k -> new ArrayList<>()).add(finding);
        }

        for (java.util.Map.Entry<ArtifactCoordinates, List<VulnerabilityFinding>> entry : byComponent.entrySet()) {
            ArtifactCoordinates vuln = entry.getKey();
            
            // 1. Classify ownership
            StringBuilder propNameOut = new StringBuilder();
            com.ibm.remediation.classifier.OwnershipClassifier classifier = new com.ibm.remediation.classifier.OwnershipClassifier();
            OwnershipClassification ownership = classifier.classify(pomFile, graph, vuln, propNameOut);

            // 2. Find matching remediation candidates from Sonatype candidates
            DependencyUpgrade chosenUpgrade = selectAllowedUpgrade(vuln, rawCandidates, ownership, propNameOut.toString(), graph, policy);
            if (chosenUpgrade != null) {
                plan.getUpgrades().add(chosenUpgrade);
            } else {
                // Report "needs human decision" or "no candidate"
                DependencyUpgrade reportOnly = new DependencyUpgrade(vuln, null, ownership, "none", "unknown");
                if (ownership == OwnershipClassification.CORPORATE_PARENT) {
                    reportOnly.setStatus("NEEDS_HUMAN");
                    reportOnly.setFailureExplanation("CORPORATE_PARENT: Modifying parent is prohibited by policy. Requires human intervention.");
                } else if (ownership == OwnershipClassification.SPRING_BOOT_MANAGED || ownership == OwnershipClassification.IMPORTED_BOM) {
                    reportOnly.setStatus("NEEDS_HUMAN");
                    reportOnly.setFailureExplanation(ownership + ": Proposing Boot or BOM upgrade is disabled by policy. Requires human decision.");
                } else {
                    reportOnly.setStatus("NO_CANDIDATE");
                    reportOnly.setFailureExplanation("No acceptable upgrade candidate version was found within the policy constraints.");
                }
                plan.getUpgrades().add(reportOnly);
            }
        }

        return plan;
    }

    private DependencyUpgrade selectAllowedUpgrade(ArtifactCoordinates vuln, List<DependencyUpgrade> candidates, OwnershipClassification ownership, String propertyName, DependencyGraph graph, Policy policy) {
        if (ownership == OwnershipClassification.CORPORATE_PARENT) {
            log.info("CORPORATE_PARENT classification does not allow automated edits. Skipping.");
            return null;
        }

        if ((ownership == OwnershipClassification.SPRING_BOOT_MANAGED || ownership == OwnershipClassification.IMPORTED_BOM) && !policy.isAllowBootOrBomUpgrade()) {
            log.info("{} classification is not allowed to be auto-edited by current policy.", ownership);
            return null;
        }

        if (ownership == OwnershipClassification.TRANSITIVE) {
            log.info("TRANSITIVE classification without direct declaration is skipped by default policy.");
            return null;
        }

        // Filter candidates
        for (DependencyUpgrade candidate : candidates) {
            if (!candidate.getOriginalComponent().equals(vuln)) {
                continue;
            }

            ArtifactCoordinates target = candidate.getTargetComponent();
            
            // Group ID filter check
            if (policy.getAllowedGroupIds() != null && !policy.getAllowedGroupIds().isEmpty()) {
                if (!policy.getAllowedGroupIds().contains(target.getGroupId())) {
                    log.info("GroupId {} not in allowedGroupIds policy list. Skipping.", target.getGroupId());
                    continue;
                }
            }

            // Upgrade level check (patch / minor)
            if (isUpgradeAllowed(vuln.getVersion(), target.getVersion(), policy.getMaxUpgradeLevel())) {
                // We found a valid upgrade! Clone and populate details.
                DependencyUpgrade upgrade = new DependencyUpgrade(
                        vuln, target, ownership, candidate.getChosenStrategy(), target.getVersion()
                );
                
                if (ownership == OwnershipClassification.DIRECT_PROPERTY) {
                    upgrade.setPropertyName(propertyName);
                }

                // Populate path
                List<String> path = graph.findPathTo(vuln.getGroupId(), vuln.getArtifactId());
                upgrade.setDependencyPath(path);
                
                upgrade.setStatus("PENDING");
                return upgrade;
            }
        }

        return null;
    }

    public static boolean isUpgradeAllowed(String current, String target, String maxLevel) {
        SemVer curVer = SemVer.parse(current);
        SemVer tgtVer = SemVer.parse(target);
        if (curVer == null || tgtVer == null) {
            // Fallback: Check major prefix match
            String curMajor = current.split("\\.")[0];
            String tgtMajor = target.split("\\.")[0];
            return curMajor.equals(tgtMajor);
        }

        // Major upgrades are NEVER allowed automatically
        if (tgtVer.major != curVer.major) {
            return false;
        }

        if ("patch".equalsIgnoreCase(maxLevel)) {
            return tgtVer.minor == curVer.minor && tgtVer.patch > curVer.patch;
        }

        if ("minor".equalsIgnoreCase(maxLevel)) {
            return tgtVer.minor > curVer.minor || (tgtVer.minor == curVer.minor && tgtVer.patch > curVer.patch);
        }

        return true;
    }

    public static class SemVer {
        int major;
        int minor;
        int patch;

        private static final Pattern SEMVER_PATTERN = Pattern.compile("^(\\d+)\\.(\\d+)\\.(\\d+)");

        public SemVer(int major, int minor, int patch) {
            this.major = major;
            this.minor = minor;
            this.patch = patch;
        }

        public static SemVer parse(String version) {
            if (version == null) return null;
            Matcher matcher = SEMVER_PATTERN.matcher(version);
            if (matcher.find()) {
                try {
                    int major = Integer.parseInt(matcher.group(1));
                    int minor = Integer.parseInt(matcher.group(2));
                    int patch = Integer.parseInt(matcher.group(3));
                    return new SemVer(major, minor, patch);
                } catch (NumberFormatException e) {
                    return null;
                }
            }
            return null;
        }
    }
}
