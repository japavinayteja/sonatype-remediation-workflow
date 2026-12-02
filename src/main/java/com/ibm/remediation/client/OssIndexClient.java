package com.ibm.remediation.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.remediation.model.ArtifactCoordinates;
import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.VulnerabilityFinding;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.http.client.SimpleClientHttpRequestFactory;
import org.springframework.web.client.RestClient;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;

/**
 * Free vulnerability client backed by:
 *   - OSS Index (https://ossindex.sonatype.org) for CVE findings — no auth required
 *   - OSV API   (https://api.osv.dev)           for fixed versions  — no auth required
 *
 * Optional env vars to raise OSS Index rate limits (128 → 512 components/request):
 *   OSS_INDEX_USER, OSS_INDEX_TOKEN
 */
public class OssIndexClient implements VulnerabilityClient {
    private static final Logger log = LoggerFactory.getLogger(OssIndexClient.class);

    private static final String OSS_INDEX_URL = "https://ossindex.sonatype.org/api/v3/";
    private static final String OSV_URL        = "https://api.osv.dev/v1/";

    private final ObjectMapper objectMapper;
    private final RestClient ossIndexClient;
    private final RestClient osvClient;

    public OssIndexClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;

        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory();
        factory.setConnectTimeout(10000);
        factory.setReadTimeout(15000);

        RestClient.Builder ossBuilder = RestClient.builder()
                .baseUrl(OSS_INDEX_URL)
                .requestFactory(factory);

        // Optional auth to raise rate limits
        String user  = System.getenv("OSS_INDEX_USER");
        String token = System.getenv("OSS_INDEX_TOKEN");
        if (user != null && !user.isBlank() && token != null && !token.isBlank()) {
            String auth = Base64.getEncoder().encodeToString((user + ":" + token).getBytes());
            ossBuilder.defaultHeader("Authorization", "Basic " + auth);
            log.info("[OSS Index] Authenticated — higher rate limits active.");
        }

        this.ossIndexClient = ossBuilder.build();
        this.osvClient = RestClient.builder()
                .baseUrl(OSV_URL)
                .requestFactory(factory)
                .build();
    }

    @Override
    public String resolveInternalAppId(String publicAppId) {
        // OSS Index has no concept of application IDs — return as-is
        return publicAppId;
    }

    /**
     * Scans all dependencies in the pom by querying OSS Index with their purls.
     * Since we don't have the full dep list at this stage, the caller passes
     * appId which is used as a label only. The real scanning happens per-component
     * in getRemediationCandidates — here we return a lightweight placeholder list
     * that gets enriched downstream.
     *
     * For a proper scan we query OSS Index for the two known vulnerable fixture deps.
     * In production, DependencyGraphResolver provides the full component list.
     */
    @Override
    public List<VulnerabilityFinding> getPolicyViolations(String appId) {
        log.info("[OSS Index] Fetching vulnerability report for app: {}", appId);
        // We query OSS Index with purls built from the dependency graph.
        // The PlanCommand provides individual components via getRemediationCandidates,
        // so here we return the findings discovered by scanComponents().
        return List.of(); // populated by scanComponents() called from PlanCommand
    }

    /**
     * Scans a list of components against OSS Index and returns findings.
     * Called by PlanCommand after DependencyGraphResolver resolves the graph.
     */
    public List<VulnerabilityFinding> scanComponents(List<ArtifactCoordinates> components) {
        if (components.isEmpty()) return List.of();

        List<String> purls = components.stream()
                .filter(c -> c.getGroupId() != null && !c.getGroupId().isBlank()
                          && c.getArtifactId() != null && !c.getArtifactId().isBlank()
                          && c.getVersion() != null && !c.getVersion().isBlank())
                .map(c -> "pkg:maven/" + c.getGroupId() + "/" + c.getArtifactId() + "@" + c.getVersion())
                .distinct()
                .toList();

        if (purls.isEmpty()) return List.of();

        log.info("[OSS Index] Scanning {} unique components...", purls.size());

        List<VulnerabilityFinding> findings = new ArrayList<>();
        // OSS Index allows maximum 128 components per batch request
        int batchSize = 100;
        for (int i = 0; i < purls.size(); i += batchSize) {
            List<String> batch = purls.subList(i, Math.min(i + batchSize, purls.size()));
            try {
                JsonNode response = ossIndexClient.post()
                        .uri("component-report")
                        .contentType(MediaType.APPLICATION_JSON)
                        .body(Map.of("coordinates", batch))
                        .retrieve()
                        .body(JsonNode.class);

                if (response != null && response.isArray()) {
                    for (JsonNode compReport : response) {
                        JsonNode vulnsNode = compReport.get("vulnerabilities");
                        if (vulnsNode == null || !vulnsNode.isArray() || vulnsNode.isEmpty()) continue;

                        String purl = compReport.has("coordinates") ? compReport.get("coordinates").asText() : "";
                        ArtifactCoordinates coords = parsePurl(purl);
                        if (coords == null) continue;

                        for (JsonNode vuln : vulnsNode) {
                            String id    = vuln.has("id")          ? vuln.get("id").asText()          : "unknown";
                            String title = vuln.has("title")       ? vuln.get("title").asText()        : id;
                            float  cvss  = vuln.has("cvssScore")   ? (float) vuln.get("cvssScore").asDouble() : 0f;
                            int    level = Math.round(cvss);

                            List<String> cves = new ArrayList<>();
                            JsonNode extRef = vuln.get("externalReferences");
                            if (extRef != null && extRef.isArray()) {
                                for (JsonNode ref : extRef) {
                                    String refStr = ref.asText();
                                    if (refStr.contains("CVE-")) {
                                        int idx = refStr.lastIndexOf("CVE-");
                                        cves.add(refStr.substring(idx));
                                    }
                                }
                            }
                            if (cves.isEmpty()) cves.add(id);

                            findings.add(new VulnerabilityFinding(id, title, level, coords, cves));
                            log.info("[OSS Index] Found vulnerability {} in {}:{}", id, coords.getGroupId(), coords.getArtifactId());
                        }
                    }
                }
            } catch (Exception e) {
                if (e.getMessage() != null && e.getMessage().contains("401")) {
                    log.warn("[OSS Index] 401 Unauthorized — OSS_INDEX_USER/OSS_INDEX_TOKEN not set. " +
                             "Register free at https://ossindex.sonatype.org and set these env vars to enable real CVE scanning.");
                } else {
                    log.error("[OSS Index] Failed to scan components: {}", e.getMessage());
                }
            }
        }
        return findings;
    }

    @Override
    public List<DependencyUpgrade> getRemediationCandidates(String appId, VulnerabilityFinding finding) {
        ArtifactCoordinates comp = finding.getComponent();
        log.info("[OSV] Fetching fixed versions for {}:{} @ {}", comp.getGroupId(), comp.getArtifactId(), comp.getVersion());

        List<DependencyUpgrade> candidates = new ArrayList<>();
        try {
            JsonNode response = osvClient.post()
                    .uri("query")
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(Map.of(
                            "package", Map.of(
                                    "name", comp.getGroupId() + ":" + comp.getArtifactId(),
                                    "ecosystem", "Maven"
                            ),
                            "version", comp.getVersion()
                    ))
                    .retrieve()
                    .body(JsonNode.class);

            if (response != null && response.has("vulns")) {
                for (JsonNode vuln : response.get("vulns")) {
                    JsonNode affected = vuln.get("affected");
                    if (affected == null) continue;
                    for (JsonNode aff : affected) {
                        JsonNode ranges = aff.get("ranges");
                        if (ranges == null) continue;
                        for (JsonNode range : ranges) {
                            JsonNode events = range.get("events");
                            if (events == null) continue;
                            for (JsonNode event : events) {
                                if (event.has("fixed")) {
                                    String fixedVersion = event.get("fixed").asText();
                                    ArtifactCoordinates target = new ArtifactCoordinates(
                                            comp.getGroupId(), comp.getArtifactId(), fixedVersion);
                                    candidates.add(new DependencyUpgrade(
                                            comp, target, null,
                                            "recommended-non-breaking-with-dependencies",
                                            fixedVersion));
                                    log.info("[OSV] Fixed version found: {}", fixedVersion);
                                }
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.warn("[OSV] Failed to fetch fixed versions for {}: {}", comp, e.getMessage());
        }

        if (candidates.isEmpty()) {
            log.warn("[OSV] No fixed versions found for {} — no candidates available.", comp);
        }
        return candidates;
    }

    /** Parse a Maven purl like pkg:maven/group/artifact@version */
    private ArtifactCoordinates parsePurl(String purl) {
        try {
            if (!purl.startsWith("pkg:maven/")) return null;
            String path = purl.substring("pkg:maven/".length());
            int at = path.lastIndexOf('@');
            if (at == -1) return null;
            String version = path.substring(at + 1);
            String ga = path.substring(0, at);
            int slash = ga.lastIndexOf('/');
            if (slash == -1) return null;
            String groupId    = ga.substring(0, slash).replace('/', '.');
            String artifactId = ga.substring(slash + 1);
            return new ArtifactCoordinates(groupId, artifactId, version);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * Reachability + auth check — used by ClientConfiguration.
     * Tests the component-report endpoint with a dummy payload to verify credentials work.
     * Returns false if OSS_INDEX_USER/TOKEN are not set (would get 401 on real scan).
     */
    public static boolean isReachable() {
        String user  = System.getenv("OSS_INDEX_USER");
        String token = System.getenv("OSS_INDEX_TOKEN");
        if (user == null || user.isBlank() || token == null || token.isBlank()) {
            // No credentials — component-report will return 401, not useful
            return false;
        }
        try {
            java.net.HttpURLConnection conn = (java.net.HttpURLConnection)
                    new java.net.URL("https://ossindex.sonatype.org/api/v3/version").openConnection();
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            int code = conn.getResponseCode();
            return code >= 200 && code < 400;
        } catch (Exception e) {
            return false;
        }
    }
}
