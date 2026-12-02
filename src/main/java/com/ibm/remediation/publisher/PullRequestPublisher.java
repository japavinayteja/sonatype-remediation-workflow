package com.ibm.remediation.publisher;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyUpgrade;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;

import java.io.File;
import java.util.List;
import java.util.Map;

@Component
public class PullRequestPublisher {
    private static final Logger log = LoggerFactory.getLogger(PullRequestPublisher.class);
    private final ObjectMapper objectMapper;
    private final RestClient restClient;
    private final boolean mockMode;
    private final String defaultGithubRepo;

    public PullRequestPublisher(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        String token = System.getenv("GITHUB_TOKEN");
        String repo = System.getenv("TARGET_REPOSITORY");
        if (repo == null || repo.isBlank()) {
            repo = System.getenv("GITHUB_REPOSITORY");
        }

        if (token == null || token.trim().isEmpty()) {
            log.info("GITHUB_TOKEN not set. PullRequestPublisher running in mock mode.");
            this.mockMode = true;
            this.restClient = null;
            this.defaultGithubRepo = (repo != null && !repo.isBlank()) ? repo : "mock-owner/mock-repo";
        } else {
            this.mockMode = false;
            this.defaultGithubRepo = (repo != null && !repo.isBlank()) ? repo : "unknown/repo";
            SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
            requestFactory.setConnectTimeout(10000);
            requestFactory.setReadTimeout(10000);

            this.restClient = RestClient.builder()
                    .baseUrl("https://api.github.com/")
                    .defaultHeader("Authorization", "Bearer " + token)
                    .defaultHeader("Accept", "application/vnd.github.v3+json")
                    .defaultHeader("User-Agent", "Sonatype-Remediation-Bot")
                    .requestFactory(requestFactory)
                    .build();
        }
    }

    public boolean publish(File repoDir, DependencyUpgrade upgrade, String baseBranch, String targetRepo) {
        String repo = (targetRepo != null && !targetRepo.isBlank()) ? targetRepo : defaultGithubRepo;
        log.info("Publishing Pull Request for upgrade: {} targeting repository: {} ...", upgrade, repo);

        String[] parts = repo.split("/");
        String owner = parts[0];
        String repoName = parts.length > 1 ? parts[1] : parts[0];

        String depFamily = upgrade.getOriginalComponent().getGroupId() + ":" + upgrade.getOriginalComponent().getArtifactId();
        String targetVersion = upgrade.getTargetVersion();
        String branchName = "remediate/" + upgrade.getOriginalComponent().getArtifactId() + "-" + targetVersion;

        String prTitle = "Remediate: Upgrade " + depFamily + " to " + targetVersion;
        String prBody = generatePrBody(upgrade);

        if (mockMode) {
            log.info("[MOCK] Simulated PR Creation/Update succeeded!");
            log.info("[MOCK] PR Title: {}", prTitle);
            log.info("[MOCK] Target Repo: {}", repo);
            log.info("[MOCK] Branch: {}", branchName);
            log.info("[MOCK] Base Branch: {}", baseBranch);
            log.info("[MOCK] PR Description:\n{}", prBody);
            upgrade.setPrUrl("https://github.com/" + repo + "/pull/mock-123");
            return true;
        }

        try {
            int existingPrNumber = findExistingOpenPr(repo, branchName);

            if (existingPrNumber != -1) {
                log.info("Found existing open PR #{} for branch {} in {}. Updating description...", existingPrNumber, branchName, repo);
                
                restClient.patch()
                        .uri("repos/{owner}/{repo}/pulls/{number}", owner, repoName, existingPrNumber)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of(
                                "title", prTitle,
                                "body", prBody
                        ))
                        .retrieve()
                        .toBodilessEntity();
                
                String prUrl = "https://github.com/" + repo + "/pull/" + existingPrNumber;
                upgrade.setPrUrl(prUrl);
                log.info("Successfully updated PR: {}", prUrl);
                return true;
            } else {
                log.info("Creating a new PR in {} for branch {} targeting {}...", repo, branchName, baseBranch);
                
                JsonNode response = restClient.post()
                        .uri("repos/{owner}/{repo}/pulls", owner, repoName)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of(
                                "title", prTitle,
                                "head", branchName,
                                "base", baseBranch,
                                "body", prBody
                        ))
                        .retrieve()
                        .body(JsonNode.class);

                if (response != null && response.has("html_url")) {
                    String prUrl = response.get("html_url").asText();
                    upgrade.setPrUrl(prUrl);
                    log.info("Successfully created PR: {}", prUrl);
                    return true;
                }
            }
        } catch (org.springframework.web.client.RestClientResponseException e) {
            log.error("GitHub API error publishing PR to {}: status={}, body={}", repo, e.getStatusCode(), e.getResponseBodyAsString(), e);
        } catch (Exception e) {
            log.error("Failed to publish PR to {}: {}", repo, e.getMessage(), e);
        }

        return false;
    }

    private String generatePrBody(DependencyUpgrade upgrade) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Sonatype Automated Vulnerability Remediation\n\n");
        sb.append("This automated security PR upgrades `")
          .append(upgrade.getOriginalComponent().getGroupId()).append(":")
          .append(upgrade.getOriginalComponent().getArtifactId())
          .append("` from `").append(upgrade.getOriginalComponent().getVersion())
          .append("` to `").append(upgrade.getTargetVersion()).append("`.\n\n");
        sb.append("### Remediation Details\n");
        sb.append("- **Dependency:** `").append(upgrade.getOriginalComponent().getGroupId()).append(":").append(upgrade.getOriginalComponent().getArtifactId()).append("`\n");
        sb.append("- **Current Version:** `").append(upgrade.getOriginalComponent().getVersion()).append("`\n");
        sb.append("- **Target Version:** **`").append(upgrade.getTargetVersion()).append("`**\n");
        sb.append("- **Ownership:** `").append(upgrade.getOwnership()).append("`\n");
        if (upgrade.getPropertyName() != null) {
            sb.append("- **Property Name:** `<").append(upgrade.getPropertyName()).append(">`\n");
        }
        sb.append("\n### Validation Results\n");
        sb.append("- **Build & Unit Tests (`mvn clean verify`):** `PASSED`\n");
        return sb.toString();
    }

    public boolean publishConsolidatedPr(File repoDir, List<DependencyUpgrade> passedUpgrades, String baseBranch, String targetRepo, String branchName) {
        String repo = (targetRepo != null && !targetRepo.isBlank()) ? targetRepo : defaultGithubRepo;
        log.info("Publishing Consolidated Pull Request for {} upgrades targeting repository: {} (branch: {}) ...", passedUpgrades.size(), repo, branchName);

        String[] parts = repo.split("/");
        String owner = parts[0];
        String repoName = parts.length > 1 ? parts[1] : parts[0];

        String prTitle = "Remediate: Automated Vulnerability Fixes (" + passedUpgrades.size() + " dependencies)";
        String prBody = generateConsolidatedPrBody(passedUpgrades);

        if (mockMode) {
            log.info("[MOCK] Simulated Consolidated PR Creation/Update succeeded!");
            log.info("[MOCK] PR Title: {}", prTitle);
            log.info("[MOCK] Target Repo: {}", repo);
            log.info("[MOCK] Branch: {}", branchName);
            log.info("[MOCK] Base Branch: {}", baseBranch);
            log.info("[MOCK] PR Description:\n{}", prBody);
            for (DependencyUpgrade u : passedUpgrades) {
                u.setPrUrl("https://github.com/" + repo + "/pull/mock-123");
            }
            return true;
        }

        try {
            int existingPrNumber = findExistingOpenPr(repo, branchName);

            if (existingPrNumber != -1) {
                log.info("Found existing open PR #{} for branch {} in {}. Updating description...", existingPrNumber, branchName, repo);
                
                restClient.patch()
                        .uri("repos/{owner}/{repo}/pulls/{number}", owner, repoName, existingPrNumber)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of(
                                "title", prTitle,
                                "body", prBody
                        ))
                        .retrieve()
                        .toBodilessEntity();
                
                String prUrl = "https://github.com/" + repo + "/pull/" + existingPrNumber;
                for (DependencyUpgrade u : passedUpgrades) {
                    u.setPrUrl(prUrl);
                }
                log.info("Successfully updated Consolidated PR: {}", prUrl);
                return true;
            } else {
                log.info("Creating a new Consolidated PR in {} for branch {} targeting {}...", repo, branchName, baseBranch);
                
                JsonNode response = restClient.post()
                        .uri("repos/{owner}/{repo}/pulls", owner, repoName)
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of(
                                "title", prTitle,
                                "head", branchName,
                                "base", baseBranch,
                                "body", prBody
                        ))
                        .retrieve()
                        .body(JsonNode.class);

                if (response != null && response.has("html_url")) {
                    String prUrl = response.get("html_url").asText();
                    for (DependencyUpgrade u : passedUpgrades) {
                        u.setPrUrl(prUrl);
                    }
                    log.info("Successfully created Consolidated PR: {}", prUrl);
                    return true;
                }
            }
        } catch (org.springframework.web.client.RestClientResponseException e) {
            log.error("GitHub API error publishing Consolidated PR to {}: status={}, body={}", repo, e.getStatusCode(), e.getResponseBodyAsString(), e);
        } catch (Exception e) {
            log.error("Failed to publish Consolidated PR to {}: {}", repo, e.getMessage(), e);
        }

        return false;
    }

    private int findExistingOpenPr(String repo, String branchName) {
        try {
            String[] parts = repo.split("/");
            String owner = parts[0];
            String repoName = parts.length > 1 ? parts[1] : parts[0];

            JsonNode array = restClient.get()
                    .uri("repos/{owner}/{repo}/pulls?state=open&head={owner}:{branch}", owner, repoName, owner, branchName)
                    .retrieve()
                    .body(JsonNode.class);

            if (array != null && array.isArray() && !array.isEmpty()) {
                return array.get(0).get("number").asInt();
            }
        } catch (Exception e) {
            log.warn("Failed to check for existing open PRs in {}: {}", repo, e.getMessage());
        }
        return -1;
    }

    private String generateConsolidatedPrBody(List<DependencyUpgrade> upgrades) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Sonatype Automated Vulnerability Remediation\n\n");
        sb.append("This automated security PR applies verified vulnerability fixes to `pom.xml`.\n\n");
        sb.append("### Remediation Summary\n\n");
        sb.append("| Dependency | Current Version | Target Version | Ownership Classification | Location / Property |\n");
        sb.append("|---|---|---|---|---|\n");
        for (DependencyUpgrade u : upgrades) {
            String dep = u.getOriginalComponent().getGroupId() + ":" + u.getOriginalComponent().getArtifactId();
            String fromVer = u.getOriginalComponent().getVersion();
            String toVer = u.getTargetVersion();
            String owner = u.getOwnership().name();
            String prop = u.getPropertyName() != null ? "`<" + u.getPropertyName() + ">`" : "`<dependency>` version";
            sb.append(String.format("| `%s` | `%s` | **`%s`** | `%s` | %s |\n", dep, fromVer, toVer, owner, prop));
        }

        sb.append("\n### Validation Results\n");
        sb.append("- **Build & Unit Tests (`mvn clean verify`):** `PASSED`\n");
        sb.append("- **POM Modifications:** Applied surgically to targeted tags without whole-file replacement.\n");
        return sb.toString();
    }
}
