package com.ibm.remediation.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.ibm.remediation.client.OssIndexClient;
import com.ibm.remediation.client.VulnerabilityClient;
import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyGraph;
import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.RemediationPlan;
import com.ibm.remediation.model.VulnerabilityFinding;
import com.ibm.remediation.planner.RemediationPlanner;
import com.ibm.remediation.resolver.DependencyGraphResolver;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

@Component
@Command(name = "plan", description = "Generates a Sonatype remediation plan", mixinStandardHelpOptions = true)
public class PlanCommand implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(PlanCommand.class);

    @Option(names = {"--application"}, required = true, description = "Sonatype Application ID")
    private String applicationId;

    @Option(names = {"--repo"}, required = true, description = "Local path to the Spring Boot repository")
    private String repoPath;

    private final VulnerabilityClient vulnerabilityClient;
    private final DependencyGraphResolver resolver;
    private final RemediationPlanner planner;
    private final ObjectMapper objectMapper;

    public PlanCommand(VulnerabilityClient vulnerabilityClient, DependencyGraphResolver resolver, RemediationPlanner planner, ObjectMapper objectMapper) {
        this.vulnerabilityClient = vulnerabilityClient;
        this.resolver = resolver;
        this.planner = planner;
        this.objectMapper = objectMapper;
    }

    @Override
    public void run() {
        log.info("Starting planning phase...");
        File repoDir = new File(repoPath);
        if (!repoDir.exists() || !repoDir.isDirectory()) {
            System.err.println("Error: Repository path does not exist or is not a directory: " + repoPath);
            return;
        }

        File pomFile = new File(repoDir, "pom.xml");
        if (!pomFile.exists()) {
            System.err.println("Error: No pom.xml found in target repository: " + repoPath);
            return;
        }

        try {
            // 1. Resolve dependency graph first (needed by OSS Index to know which components to scan)
            DependencyGraph graph = resolver.resolve(repoDir);

            // 2. Resolve application ID
            String internalId = vulnerabilityClient.resolveInternalAppId(applicationId);

            // 3. Fetch vulnerability findings.
            //    OssIndexClient needs the component list from the graph to scan;
            //    SonatypeClient uses the appId directly.
            List<VulnerabilityFinding> findings;
            if (vulnerabilityClient instanceof OssIndexClient ossClient) {
                java.util.Set<ArtifactCoordinates> allComponents = new java.util.LinkedHashSet<>();
                allComponents.addAll(graph.getDirectDependencies());
                collectAllNodes(graph.getRoot(), allComponents);
                findings = ossClient.scanComponents(new ArrayList<>(allComponents));
            } else {
                findings = vulnerabilityClient.getPolicyViolations(internalId);
            }
            log.info("Retrieved {} vulnerability findings.", findings.size());

            // 4. Query remediation candidates for each unique vulnerable component
            java.util.Map<String, List<DependencyUpgrade>> candidateCache = new java.util.HashMap<>();
            List<DependencyUpgrade> rawCandidates = new ArrayList<>();
            for (VulnerabilityFinding finding : findings) {
                String compKey = finding.getComponent().toString();
                List<DependencyUpgrade> candidates = candidateCache.computeIfAbsent(compKey,
                        k -> vulnerabilityClient.getRemediationCandidates(internalId, finding));
                rawCandidates.addAll(candidates);
            }

            // 5. Generate plan with standard policy rules
            RemediationPlanner.Policy policy = new RemediationPlanner.Policy();
            // In a real CLI, we can bind options for maxUpgradeLevel, etc. Here we use standard MVP rules.
            policy.setMaxUpgradeLevel("minor");
            policy.setAllowBootOrBomUpgrade(false); // Default false, matching direct literal/property editing rules

            RemediationPlan plan = planner.plan(applicationId, pomFile, graph, findings, rawCandidates, policy);
            // (graph already resolved above)

            // Print summary
            System.out.println("\n=======================================================");
            System.out.println(" SONATYPE VULNERABILITY REMEDIATION PLAN               ");
            System.out.println("=======================================================");
            System.out.println("Application ID: " + plan.getApplicationId());
            System.out.println("Repository:     " + plan.getRepository());
            System.out.println("Findings found: " + plan.getFindings().size());
            System.out.println("Planned Fixes:  " + plan.getUpgrades().size());
            System.out.println("-------------------------------------------------------");
            for (DependencyUpgrade upgrade : plan.getUpgrades()) {
                System.out.println("Vulnerable: " + upgrade.getOriginalComponent());
                System.out.println("  Owner:    " + upgrade.getOwnership());
                System.out.println("  Strategy: " + upgrade.getChosenStrategy());
                System.out.println("  Target:   " + upgrade.getTargetVersion());
                System.out.println("  Status:   " + upgrade.getStatus());
                if (upgrade.getFailureExplanation() != null) {
                    System.out.println("  Reason:   " + upgrade.getFailureExplanation());
                }
                System.out.println();
            }
            System.out.println("=======================================================");

            // Write plan.json to current working directory
            File outputFile = new File("plan.json");
            objectMapper.enable(SerializationFeature.INDENT_OUTPUT);
            objectMapper.writeValue(outputFile, plan);
            log.info("Successfully wrote plan to {}", outputFile.getAbsolutePath());

        } catch (Exception e) {
            log.error("An error occurred during planning phase: {}", e.getMessage(), e);
        }
    }

    private void collectAllNodes(com.ibm.remediation.model.DependencyNode node, java.util.Set<ArtifactCoordinates> target) {
        if (node == null) return;
        if (node.getGroupId() != null && node.getArtifactId() != null && node.getVersion() != null) {
            target.add(new ArtifactCoordinates(node.getGroupId(), node.getArtifactId(), node.getVersion()));
        }
        for (com.ibm.remediation.model.DependencyNode child : node.getChildren()) {
            collectAllNodes(child, target);
        }
    }
}
