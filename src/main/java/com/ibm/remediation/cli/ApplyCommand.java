package com.ibm.remediation.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.ibm.remediation.executor.PatchExecutor;
import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.RemediationPlan;
import com.ibm.remediation.validator.ValidationRunner;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;

@Component
@Command(name = "apply", description = "Applies and validates the remediation plan", mixinStandardHelpOptions = true)
public class ApplyCommand implements Runnable {
    private static final Logger log = LoggerFactory.getLogger(ApplyCommand.class);

    @Option(names = {"--plan"}, required = true, description = "Path to the plan.json file")
    private String planFilePath;

    @Option(names = {"--skip-rescan"}, description = "Skip the Sonatype re-scan step (also honoured via SKIP_RESCAN=true env var)")
    private boolean skipRescan;

    @Option(names = {"--dry-run"}, description = "Validate in a temp workspace but do NOT write the patched pom.xml back to the source repo (useful for mock/offline testing)")
    private boolean dryRun;

    private final PatchExecutor patchExecutor;
    private final ValidationRunner validationRunner;
    private final ObjectMapper objectMapper;

    public ApplyCommand(PatchExecutor patchExecutor, ValidationRunner validationRunner, ObjectMapper objectMapper) {
        this.patchExecutor = patchExecutor;
        this.validationRunner = validationRunner;
        this.objectMapper = objectMapper;
    }

    @Override
    public void run() {
        log.info("Starting execution and validation phase...");
        File planFile = new File(planFilePath);
        if (!planFile.exists()) {
            System.err.println("Error: Plan file does not exist: " + planFilePath);
            return;
        }

        try {
            RemediationPlan plan = objectMapper.readValue(planFile, RemediationPlan.class);
            log.info("Loaded plan for App: {} from {}", plan.getApplicationId(), planFilePath);

            File originalRepo = new File(plan.getRepository());
            File originalPom = new File(originalRepo, "pom.xml");

            for (DependencyUpgrade upgrade : plan.getUpgrades()) {
                if (!"PENDING".equals(upgrade.getStatus())) {
                    log.info("Skipping upgrade for {}: Status is {}", upgrade.getOriginalComponent(), upgrade.getStatus());
                    continue;
                }
                executeRepairLoop(plan, upgrade, originalRepo, originalPom);
            }

            objectMapper.enable(SerializationFeature.INDENT_OUTPUT);
            objectMapper.writeValue(planFile, plan);
            log.info("Updated plan results saved to {}", planFile.getAbsolutePath());

        } catch (Exception e) {
            log.error("An error occurred during apply phase: {}", e.getMessage(), e);
        }
    }

    private void executeRepairLoop(RemediationPlan plan, DependencyUpgrade upgrade, File originalRepo, File originalPom) {
        int attempts = 0;
        boolean success = false;
        List<String> candidates = getAlternativeCandidates(upgrade);

        while (attempts < 3 && !success) {
            attempts++;
            log.info("--- Attempt {}/3 for: {} -> {}", attempts, upgrade.getOriginalComponent(), upgrade.getTargetVersion());

            File tempDir = null;
            try {
                tempDir = createTempWorkspace(originalRepo);
                File tempPom = new File(tempDir, "pom.xml");

                boolean patched = patchExecutor.executePatch(tempPom, upgrade);
                if (!patched) {
                    upgrade.setStatus("FAILED");
                    upgrade.setFailureExplanation("Patch could not be applied to pom.xml.");
                    break;
                }

                success = validationRunner.validate(tempDir, plan.getApplicationId(), upgrade, skipRescan);

                if (success) {
                    if (dryRun) {
                        log.info("[DRY-RUN] Validation passed — skipping write-back to source repo. Original pom.xml is unchanged.");
                    } else {
                        Files.copy(tempPom.toPath(), originalPom.toPath(), StandardCopyOption.REPLACE_EXISTING);
                        log.info("Patched pom.xml written back to source repo.");
                    }
                    upgrade.setDiffSummary(buildDiffSummary(upgrade));
                    upgrade.setStatus("PASSED");
                    log.info("Validation PASSED on attempt {}.", attempts);
                } else {
                    log.warn("Validation FAILED on attempt {}. Reason: {}", attempts, upgrade.getFailureExplanation());
                    if (upgrade.getBuildLog() != null && !upgrade.getBuildLog().isBlank()) {
                        String[] lines = upgrade.getBuildLog().split("\n");
                        int start = Math.max(0, lines.length - 25);
                        log.warn("Build output tail:\n{}", String.join("\n", java.util.Arrays.copyOfRange(lines, start, lines.length)));
                    }
                    if (!candidates.isEmpty()) {
                        String next = candidates.remove(0);
                        log.info("Trying next candidate version: {}", next);
                        upgrade.setTargetVersion(next);
                        if (upgrade.getTargetComponent() != null) {
                            upgrade.getTargetComponent().setVersion(next);
                        }
                    } else {
                        log.error("No more candidates. Giving up after {} attempt(s).", attempts);
                        upgrade.setStatus("FAILED");
                        break;
                    }
                }
            } catch (Exception e) {
                log.error("Error in repair loop: {}", e.getMessage(), e);
                upgrade.setStatus("FAILED");
                upgrade.setFailureExplanation("Exception: " + e.getMessage());
            } finally {
                if (tempDir != null) deleteDir(tempDir);
            }
        }

        if (!success && !"FAILED".equals(upgrade.getStatus())) {
            upgrade.setStatus("FAILED");
            upgrade.setFailureExplanation("Maximum repair attempts reached.");
        }
    }

    private List<String> getAlternativeCandidates(DependencyUpgrade upgrade) {
        List<String> versions = new ArrayList<>();
        String base = upgrade.getOriginalComponent().getVersion();
        try {
            int lastDot = base.lastIndexOf('.');
            if (lastDot != -1) {
                int patch = Integer.parseInt(base.substring(lastDot + 1));
                String prefix = base.substring(0, lastDot + 1);
                versions.add(prefix + (patch + 1));
                versions.add(prefix + (patch + 2));
            }
        } catch (Exception ignored) {}
        versions.remove(upgrade.getTargetVersion());
        return versions;
    }

    private File createTempWorkspace(File source) throws IOException {
        Path temp = Files.createTempDirectory("remediate-workspace-");
        copyDir(source.toPath(), temp);
        return temp.toFile();
    }

    private void copyDir(Path source, Path target) throws IOException {
        Files.walk(source).forEach(path -> {
            try {
                Path dest = target.resolve(source.relativize(path));
                if (Files.isDirectory(path)) {
                    if (!Files.exists(dest)) Files.createDirectory(dest);
                } else {
                    Files.copy(path, dest, StandardCopyOption.REPLACE_EXISTING);
                }
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        });
    }

    private void deleteDir(File dir) {
        try {
            Files.walk(dir.toPath())
                    .sorted(Comparator.reverseOrder())
                    .map(Path::toFile)
                    .forEach(File::delete);
        } catch (IOException ignored) {}
    }

    private String buildDiffSummary(DependencyUpgrade upgrade) {
        return "--- pom.xml\n+++ pom.xml\n"
                + "-    <version>" + upgrade.getOriginalComponent().getVersion() + "</version>\n"
                + "+    <version>" + upgrade.getTargetVersion() + "</version>";
    }
}
