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
 * VulnerabilityClient backed by Sonatype Lifecycle (IQ Server).
 * Selected automatically when IQ_SERVER_URL + SONATYPE_USER + SONATYPE_TOKEN are all set.
 * Instantiated by ClientConfiguration — not a @Component.
 */
public class SonatypeClient implements VulnerabilityClient {
    private static final Logger log = LoggerFactory.getLogger(SonatypeClient.class);

    private final ObjectMapper objectMapper;
    private final RestClient restClient;

    public SonatypeClient(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        String url   = System.getenv("IQ_SERVER_URL");
        String user  = System.getenv("SONATYPE_USER");
        String token = System.getenv("SONATYPE_TOKEN");

        String auth = Base64.getEncoder().encodeToString((user + ":" + token).getBytes());
        SimpleClientHttpRequestFactory requestFactory = new SimpleClientHttpRequestFactory();
        requestFactory.setConnectTimeout(10000);
        requestFactory.setReadTimeout(10000);

        this.restClient = RestClient.builder()
                .baseUrl(url.endsWith("/") ? url : url + "/")
                .defaultHeader("Authorization", "Basic " + auth)
                .requestFactory(requestFactory)
                .build();

        log.info("[Sonatype] Connected to IQ Server at {}", url);
    }

    @Override
    public String resolveInternalAppId(String publicAppId) {
        try {
            log.info("[Sonatype] Resolving internal app ID for publicId: {}", publicAppId);
            JsonNode node = restClient.get()
                    .uri("api/v2/applications?publicId={id}", publicAppId)
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(JsonNode.class);

            if (node != null && node.has("applications")
                    && node.get("applications").isArray()
                    && !node.get("applications").isEmpty()) {
                String internalId = node.get("applications").get(0).get("id").asText();
                log.info("[Sonatype] Resolved {} → {}", publicAppId, internalId);
                return internalId;
            }
        } catch (Exception e) {
            log.warn("[Sonatype] Could not resolve internal app ID for {}: {}. Using public ID.", publicAppId, e.getMessage());
        }
        return publicAppId;
    }

    @Override
    public List<VulnerabilityFinding> getPolicyViolations(String internalAppId) {
        List<VulnerabilityFinding> findings = new ArrayList<>();
        try {
            log.info("[Sonatype] Fetching policy violations for app: {}", internalAppId);
            JsonNode response = restClient.get()
                    .uri("api/v2/applications/{id}/violations", internalAppId)
                    .accept(MediaType.APPLICATION_JSON)
                    .retrieve()
                    .body(JsonNode.class);

            if (response != null && response.has("violations") && response.get("violations").isArray()) {
                for (JsonNode violation : response.get("violations")) {
                    String policyId   = violation.has("policyId")   ? violation.get("policyId").asText()   : "unknown";
                    String policyName = violation.has("policyName") ? violation.get("policyName").asText() : "unknown";
                    int    level      = violation.has("threatLevel") ? violation.get("threatLevel").asInt() : 0;

                    JsonNode compNode = violation.get("component");
                    if (compNode != null) {
                        ArtifactCoordinates coords = parseComponentNode(compNode);
                        if (coords != null) {
                            List<String> cves = new ArrayList<>();
                            JsonNode constraints = violation.get("constraintViolations");
                            if (constraints != null && constraints.isArray()) {
                                for (JsonNode c : constraints) {
                                    JsonNode reasons = c.get("reasons");
                                    if (reasons != null && reasons.isArray()) {
                                        for (JsonNode r : reasons) {
                                            JsonNode ref = r.get("reference");
                                            if (ref != null && ref.has("id")) cves.add(ref.get("id").asText());
                                        }
                                    }
                                }
                            }
                            findings.add(new VulnerabilityFinding(policyId, policyName, level, coords, cves));
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.error("[Sonatype] Error fetching policy violations: {}", e.getMessage(), e);
        }
        return findings;
    }

    @Override
    public List<DependencyUpgrade> getRemediationCandidates(String internalAppId, VulnerabilityFinding finding) {
        List<DependencyUpgrade> candidates = new ArrayList<>();
        try {
            ArtifactCoordinates comp = finding.getComponent();
            log.info("[Sonatype] Querying remediation candidates for {} in app {}", comp, internalAppId);

            Map<String, Object> body = Map.of(
                "componentIdentifier", Map.of(
                    "format", "maven",
                    "coordinates", Map.of(
                        "groupId",    comp.getGroupId(),
                        "artifactId", comp.getArtifactId(),
                        "version",    comp.getVersion(),
                        "extension",  comp.getExtension()  != null ? comp.getExtension()  : "jar",
                        "classifier", comp.getClassifier() != null ? comp.getClassifier() : ""
                    )
                )
            );

            JsonNode response = restClient.post()
                    .uri("api/v2/components/remediation/application/{id}?stageId=develop", internalAppId)
                    .contentType(MediaType.APPLICATION_JSON)
                    .body(body)
                    .retrieve()
                    .body(JsonNode.class);

            if (response != null && response.has("remediation")) {
                JsonNode remNode = response.get("remediation");
                if (remNode.has("versionChanges") && remNode.get("versionChanges").isArray()) {
                    for (JsonNode change : remNode.get("versionChanges")) {
                        String type = change.has("type") ? change.get("type").asText() : "";
                        JsonNode targetNode = change.get("component");
                        if (targetNode != null) {
                            ArtifactCoordinates target = parseComponentNode(targetNode);
                            if (target != null) {
                                candidates.add(new DependencyUpgrade(comp, target, null, type, target.getVersion()));
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.error("[Sonatype] Error fetching remediation candidates for {}: {}", finding.getComponent(), e.getMessage());
        }
        return candidates;
    }

    private ArtifactCoordinates parseComponentNode(JsonNode compNode) {
        if (compNode.has("componentIdentifier")) {
            JsonNode idNode = compNode.get("componentIdentifier");
            if (idNode.has("coordinates")) {
                JsonNode c = idNode.get("coordinates");
                return new ArtifactCoordinates(
                        c.has("groupId")    ? c.get("groupId").asText()    : "",
                        c.has("artifactId") ? c.get("artifactId").asText() : "",
                        c.has("version")    ? c.get("version").asText()    : "",
                        c.has("extension")  ? c.get("extension").asText()  : "jar",
                        c.has("classifier") ? c.get("classifier").asText() : ""
                );
            }
        }
        if (compNode.has("packageUrl")) {
            String purl = compNode.get("packageUrl").asText();
            if (purl.startsWith("pkg:maven/")) {
                String path = purl.substring("pkg:maven/".length());
                int q = path.indexOf('?'); if (q != -1) path = path.substring(0, q);
                int at = path.lastIndexOf('@'); if (at == -1) return null;
                String version = path.substring(at + 1);
                String ga = path.substring(0, at);
                int slash = ga.lastIndexOf('/'); if (slash == -1) return null;
                return new ArtifactCoordinates(
                        ga.substring(0, slash).replace('/', '.'), ga.substring(slash + 1), version);
            }
        }
        return null;
    }
}
