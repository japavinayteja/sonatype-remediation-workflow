package com.ibm.remediation.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.RemediationPlan;
import com.ibm.remediation.publisher.PullRequestPublisher;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;

@Component
@Command(name = "pr", description = "Creates or updates pull requests for passed remediations", mixinStandardHelpOptions = true)
public class PrCommand implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(PrCommand.class);

    @Option(names = {"--plan"}, required = true, description = "Path to the plan.json file")
    private String planFilePath;

    @Option(names = {"--repo-dir"}, required = false, description = "Path to the target repo checkout (overrides plan.json repository field)")
    private String repoDirOverride;

    @Option(names = {"--target-repo"}, required = false, description = "Target GitHub repository in owner/repo format")
    private String targetRepo;

    @Option(names = {"--consolidated"}, required = false, description = "Consolidate all passed upgrades into a single branch and pull request")
    private boolean consolidated = false;

    @Option(names = {"--branch-name"}, required = false, description = "Custom branch name for consolidated PR (default: remediate/vulnerability-fixes)")
    private String customBranchName;

    @Option(names = {"--base-branch"}, required = false, defaultValue = "main", description = "Base branch to target (default: main)")
    private String baseBranch = "main";

    private final PullRequestPublisher publisher;
    private final com.ibm.remediation.executor.PatchExecutor patchExecutor;
    private final ObjectMapper objectMapper;

    public PrCommand(PullRequestPublisher publisher, com.ibm.remediation.executor.PatchExecutor patchExecutor, ObjectMapper objectMapper) {
        this.publisher = publisher;
        this.patchExecutor = patchExecutor;
        this.objectMapper = objectMapper;
    }

    @Override
    public void run() {
        log.info("Starting Pull Request publishing phase...");
        File planFile = new File(planFilePath);
        if (!planFile.exists()) {
            System.err.println("Error: Plan file does not exist: " + planFilePath);
            return;
        }

        try {
            RemediationPlan plan = objectMapper.readValue(planFile, RemediationPlan.class);
            log.info("Loaded plan for App: {} from {}", plan.getApplicationId(), planFilePath);

            // Allow the repo dir to be overridden from CLI (used in GHA where the checkout path is known)
            String repoDirPath = repoDirOverride != null ? repoDirOverride : plan.getRepository();
            File repoDir = new File(repoDirPath);

            String githubToken = System.getenv("GITHUB_TOKEN");
            String effectiveRepo = (targetRepo != null && !targetRepo.isBlank())
                    ? targetRepo
                    : (System.getenv("TARGET_REPOSITORY") != null && !System.getenv("TARGET_REPOSITORY").isBlank()
                            ? System.getenv("TARGET_REPOSITORY")
                            : System.getenv("GITHUB_REPOSITORY"));

            boolean mockMode = githubToken == null || githubToken.isBlank() || effectiveRepo == null || effectiveRepo.isBlank();

            log.info("PR publication target repository: {}", effectiveRepo);
            if (mockMode) {
                log.warn("GITHUB_TOKEN or TARGET_REPOSITORY not set — running in mock mode. No real PRs will be created.");
            }

            boolean isConsolidated = consolidated || "true".equalsIgnoreCase(System.getenv("CONSOLIDATED_PR"));

            List<DependencyUpgrade> passedUpgrades = new ArrayList<>();
            for (DependencyUpgrade upgrade : plan.getUpgrades()) {
                if ("PASSED".equals(upgrade.getStatus())) {
                    passedUpgrades.add(upgrade);
                } else {
                    log.info("Skipping PR for {}: Status is {}", upgrade.getOriginalComponent(), upgrade.getStatus());
                }
            }

            if (passedUpgrades.isEmpty()) {
                log.info("No PASSED upgrades found in plan. Skipping PR creation.");
                return;
            }

            if (!mockMode) {
                // Configure git remote with token for authenticated push
                configureGitRemote(repoDir, githubToken, effectiveRepo);
            }

            if (isConsolidated) {
                String branchName = (customBranchName != null && !customBranchName.isBlank())
                        ? customBranchName
                        : "remediate/vulnerability-fixes";

                log.info("Processing Consolidated PR for {} upgrades (branch: {})", passedUpgrades.size(), branchName);

                if (!mockMode) {
                    boolean gitSuccess = runConsolidatedGitPushSequence(repoDir, passedUpgrades, branchName);
                    if (!gitSuccess) {
                        log.error("Failed to push consolidated branch {}. Skipping PR creation.", branchName);
                        return;
                    }
                } else {
                    log.info("[MOCK] Simulating Git push for consolidated branch: {}", branchName);
                }

                boolean prSuccess = publisher.publishConsolidatedPr(repoDir, passedUpgrades, baseBranch != null ? baseBranch : "main", effectiveRepo, branchName);
                if (prSuccess) {
                    log.info("Consolidated PR published successfully.");
                } else {
                    log.error("Failed to create/update Consolidated PR.");
                }
            } else {
                for (DependencyUpgrade upgrade : passedUpgrades) {
                    String branchName = "remediate/" + upgrade.getOriginalComponent().getArtifactId() + "-" + upgrade.getTargetVersion();
                    log.info("Processing PR for: {} -> {} (branch: {})", upgrade.getOriginalComponent(), upgrade.getTargetVersion(), branchName);

                    if (!mockMode) {
                        boolean gitSuccess = runGitPushSequence(repoDir, upgrade, branchName);
                        if (!gitSuccess) {
                            log.error("Failed to push branch {}. Skipping PR creation.", branchName);
                            continue;
                        }
                    } else {
                        log.info("[MOCK] Simulating Git push for branch: {}", branchName);
                    }

                    boolean prSuccess = publisher.publish(repoDir, upgrade, baseBranch != null ? baseBranch : "main", effectiveRepo);
                    if (prSuccess) {
                        log.info("PR published: {}", upgrade.getPrUrl());
                    } else {
                        log.error("Failed to create/update PR.");
                    }
                }
            }

            objectMapper.enable(SerializationFeature.INDENT_OUTPUT);
            objectMapper.writeValue(planFile, plan);
            log.info("PR phase finished. Saved updated plan.json.");

        } catch (Exception e) {
            log.error("An error occurred during PR phase: {}", e.getMessage(), e);
        }
    }

    private void configureGitRemote(File repoDir, String token, String githubRepo) {
        try {
            // Set authenticated remote URL so push works without interactive credentials
            String remoteUrl = "https://x-access-token:" + token + "@github.com/" + githubRepo + ".git";
            runGitCommand(repoDir, "remote", "set-url", "origin", remoteUrl);
            runGitCommand(repoDir, "config", "user.name", "Sonatype Remediation Bot");
            runGitCommand(repoDir, "config", "user.email", "remediation-bot@users.noreply.github.com");
            log.info("Git remote configured for authenticated push to {}", githubRepo);
        } catch (Exception e) {
            log.warn("Failed to configure git remote: {}", e.getMessage());
        }
    }

    private boolean runConsolidatedGitPushSequence(File repoDir, List<DependencyUpgrade> upgrades, String branchName) {
        try {
            log.info("Resetting repo to clean main branch...");
            runGitCommand(repoDir, "checkout", "main");
            runGitCommand(repoDir, "reset", "--hard", "HEAD");

            log.info("Creating consolidated branch {} from main...", branchName);
            runGitCommand(repoDir, "checkout", "-B", branchName);

            File pomFile = new File(repoDir, "pom.xml");
            int patchedCount = 0;
            for (DependencyUpgrade upgrade : upgrades) {
                boolean patched = patchExecutor.executePatch(pomFile, upgrade);
                if (patched) {
                    patchedCount++;
                } else {
                    log.warn("Failed to patch pom.xml for upgrade: {}", upgrade.getOriginalComponent());
                }
            }

            if (patchedCount == 0) {
                log.error("No patches could be applied on consolidated branch {}", branchName);
                return false;
            }

            runGitCommand(repoDir, "add", "pom.xml");

            String commitMsg = "remediate: apply automated vulnerability fixes for " + patchedCount + " dependencies";
            runGitCommand(repoDir, "commit", "-m", commitMsg);

            log.info("Pushing consolidated branch {} to origin...", branchName);
            runGitCommand(repoDir, "push", "-f", "origin", branchName);

            // Return to main and clean up
            runGitCommand(repoDir, "checkout", "main");
            runGitCommand(repoDir, "reset", "--hard", "HEAD");
            return true;
        } catch (Exception e) {
            log.error("Consolidated Git push sequence failed: {}", e.getMessage());
            return false;
        }
    }

    private boolean runGitPushSequence(File repoDir, DependencyUpgrade upgrade, String branchName) {
        try {
            log.info("Resetting repo to clean main branch...");
            runGitCommand(repoDir, "checkout", "main");
            runGitCommand(repoDir, "reset", "--hard", "HEAD");

            log.info("Creating branch {} from main...", branchName);
            runGitCommand(repoDir, "checkout", "-B", branchName);

            File pomFile = new File(repoDir, "pom.xml");
            boolean patched = patchExecutor.executePatch(pomFile, upgrade);
            if (!patched) {
                log.error("Failed to patch pom.xml on branch {}", branchName);
                return false;
            }

            runGitCommand(repoDir, "add", "pom.xml");

            String commitMsg = "remediate: upgrade "
                    + upgrade.getOriginalComponent().getGroupId() + ":"
                    + upgrade.getOriginalComponent().getArtifactId()
                    + " to " + upgrade.getTargetVersion();
            runGitCommand(repoDir, "commit", "-m", commitMsg);

            log.info("Pushing branch {} to origin...", branchName);
            runGitCommand(repoDir, "push", "-f", "origin", branchName);

            // Return to main and clean up
            runGitCommand(repoDir, "checkout", "main");
            runGitCommand(repoDir, "reset", "--hard", "HEAD");
            return true;
        } catch (Exception e) {
            log.error("Git push sequence failed: {}", e.getMessage());
            return false;
        }
    }

    private void runGitCommand(File repoDir, String... args) throws Exception {
        List<String> cmd = new ArrayList<>();
        cmd.add("git");
        for (String arg : args) cmd.add(arg);

        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(repoDir);
        pb.redirectErrorStream(true);
        Process p = pb.start();

        StringBuilder out = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
            String line;
            while ((line = reader.readLine()) != null) out.append(line).append("\n");
        }

        int exitCode = p.waitFor();
        if (exitCode != 0) {
            // Redact token from logs before printing
            String safeOut = out.toString().replaceAll("x-access-token:[^@]+@", "x-access-token:***@");
            log.warn("git {} failed (exit {}): {}", String.join(" ", args), exitCode, safeOut);
            throw new RuntimeException("git command failed with exit code " + exitCode);
        }
    }
}
