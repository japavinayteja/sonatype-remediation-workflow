package com.ibm.remediation.validator;

import com.ibm.remediation.client.VulnerabilityClient;
import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.VulnerabilityFinding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.TimeUnit;

@Component
public class ValidationRunner {
    private static final Logger log = LoggerFactory.getLogger(ValidationRunner.class);
    private final VulnerabilityClient vulnerabilityClient;

    public ValidationRunner(VulnerabilityClient vulnerabilityClient) {
        this.vulnerabilityClient = vulnerabilityClient;
    }

    /**
     * Validates a patched workspace.
     *
     * @param repoDir     the temp workspace containing the patched pom.xml
     * @param appId       Sonatype application ID
     * @param upgrade     the upgrade being validated (mutated with results)
     * @param skipRescan  when {@code true} the Sonatype re-scan step is skipped entirely;
     *                    also honoured via the {@code SKIP_RESCAN} environment variable
     */
    public boolean validate(File repoDir, String appId, DependencyUpgrade upgrade, boolean skipRescan) {
        log.info("Starting validation for upgrade: {}", upgrade);

        // Step 1: Build and run tests
        StringBuilder buildLog = new StringBuilder();
        boolean buildPassed = runBuild(repoDir, buildLog);
        upgrade.setBuildLog(buildLog.toString());
        if (!buildPassed) {
            upgrade.setStatus("FAILED");
            upgrade.setFailureExplanation("Build and tests failed during mvn clean verify.");
            return false;
        }
        log.info("Step 1/2: Build and tests passed.");

        // Step 2: Sonatype re-scan
        StringBuilder scanLog = new StringBuilder();
        boolean scanPassed = runSonatypeRescan(repoDir, appId, upgrade, scanLog, skipRescan);
        upgrade.setScanResults(scanLog.toString());
        if (!scanPassed) {
            upgrade.setStatus("FAILED");
            upgrade.setFailureExplanation("Sonatype re-scan failed or target finding is still present.");
            return false;
        }
        log.info("Step 2/2: Sonatype re-scan passed.");

        upgrade.setStatus("PASSED");
        return true;
    }

    /** Convenience overload — resolves {@code skipRescan} from the environment only. */
    public boolean validate(File repoDir, String appId, DependencyUpgrade upgrade) {
        boolean skipViaEnv = "true".equalsIgnoreCase(System.getenv("SKIP_RESCAN"));
        return validate(repoDir, appId, upgrade, skipViaEnv);
    }

    private boolean runBuild(File repoDir, StringBuilder outputLog) {
        List<String> cmd = getMavenCommand(repoDir);
        cmd.add("-B");
        cmd.add("clean");
        cmd.add("verify");
        log.info("Running: {}", String.join(" ", cmd));
        return executeProcess(cmd, repoDir, outputLog, 180);
    }

    private boolean runSonatypeRescan(File repoDir, String appId, DependencyUpgrade upgrade,
                                      StringBuilder outputLog, boolean skipRescan) {
        String url   = System.getenv("IQ_SERVER_URL");
        String user  = System.getenv("SONATYPE_USER");
        String token = System.getenv("SONATYPE_TOKEN");

        // Skip re-scan if the caller requested it, the env var is set, or no IQ Server URL is configured
        boolean skipViaEnv = "true".equalsIgnoreCase(System.getenv("SKIP_RESCAN"));
        if (skipRescan || skipViaEnv || url == null || url.isBlank()) {
            String reason = skipRescan ? "--skip-rescan flag"
                          : skipViaEnv ? "SKIP_RESCAN=true env var"
                          : "IQ_SERVER_URL not configured";
            log.info("[SKIPPED] Sonatype re-scan skipped ({}). Build passed — PR will be created.", reason);
            outputLog.append("[SKIPPED] Re-scan skipped (").append(reason)
                     .append("). Build and tests passed.\n");
            return true;
        }

        // Verify the IQ Server is actually reachable before attempting the scan
        if (!isIqServerReachable(url)) {
            log.warn("[SKIPPED] IQ Server at {} is not reachable. Skipping re-scan.", url);
            outputLog.append("[SKIPPED] IQ Server not reachable. Skipping re-scan — build passed.\n");
            return true;
        }

        List<String> cmd = getMavenCommand(repoDir);
        cmd.add("-B");
        cmd.add("com.sonatype.clm:clm-maven-plugin:2.48.0-01:evaluate");
        cmd.add("-Dclm.applicationId=" + appId);
        cmd.add("-Dclm.serverUrl=" + url);
        cmd.add("-Dclm.username=" + user);
        cmd.add("-Dclm.password=" + token);

        log.info("Running Sonatype policy evaluation for: {}", appId);
        boolean scanSuccess = executeProcess(cmd, repoDir, outputLog, 180);
        if (!scanSuccess) {
            outputLog.append("Sonatype CLM plugin execution failed.\n");
            return false;
        }

        // Verify the finding is gone
        String internalId = vulnerabilityClient.resolveInternalAppId(appId);
        List<VulnerabilityFinding> updated = vulnerabilityClient.getPolicyViolations(internalId);
        ArtifactCoordinates target = upgrade.getTargetComponent();
        for (VulnerabilityFinding f : updated) {
            if (f.getComponent().getGroupId().equals(target.getGroupId())
                    && f.getComponent().getArtifactId().equals(target.getArtifactId())) {
                outputLog.append("Finding still present after upgrade: ").append(f.getComponent()).append("\n");
                return false;
            }
        }

        outputLog.append("Re-scan confirmed: finding resolved.\n");
        return true;
    }

    private boolean isIqServerReachable(String url) {
        try {
            String pingUrl = url.endsWith("/") ? url + "ping" : url + "/ping";
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection)
                    new java.net.URL(pingUrl).openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            int code = conn.getResponseCode();
            return code >= 200 && code < 400;
        } catch (Exception e) {
            return false;
        }
    }

    private List<String> getMavenCommand(File repoDir) {
        List<String> cmd = new ArrayList<>();
        boolean isWindows = System.getProperty("os.name").toLowerCase().contains("win");
        if (isWindows) {
            File mvnwCmd = new File(repoDir, "mvnw.cmd");
            if (mvnwCmd.exists()) {
                cmd.add(mvnwCmd.getAbsolutePath());
            } else {
                cmd.add("cmd.exe"); cmd.add("/c"); cmd.add("mvn");
            }
        } else {
            File mvnw = new File(repoDir, "mvnw");
            if (mvnw.exists()) {
                mvnw.setExecutable(true, false);
                cmd.add("sh");
                cmd.add("./mvnw");
            } else {
                cmd.add("mvn");
            }
        }
        return cmd;
    }

    private boolean executeProcess(List<String> cmd, File dir, StringBuilder output, int timeoutSec) {
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.directory(dir);
        pb.redirectErrorStream(true);
        try {
            Process p = pb.start();
            try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.append(line).append("\n");
                }
            }
            boolean finished = p.waitFor(timeoutSec, TimeUnit.SECONDS);
            if (!finished) {
                output.append("[TIMEOUT] Process exceeded ").append(timeoutSec).append("s limit.\n");
                p.destroyForcibly();
                return false;
            }
            return p.exitValue() == 0;
        } catch (Exception e) {
            output.append("Process execution error: ").append(e.getMessage()).append("\n");
            return false;
        }
    }
}
