package com.ibm.remediation.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Selects the VulnerabilityClient implementation at startup:
 *
 *   IQ_SERVER_URL set  →  SonatypeClient  (IQ Server REST API)
 *   Otherwise          →  OssIndexClient  (Sonatype OSS Index fallback)
 */
@Configuration
public class ClientConfiguration {
    private static final Logger log = LoggerFactory.getLogger(ClientConfiguration.class);

    @Bean
    public VulnerabilityClient vulnerabilityClient(ObjectMapper objectMapper) {
        String iqUrl   = System.getenv("IQ_SERVER_URL");
        String iqUser  = System.getenv("SONATYPE_USER");
        String iqToken = System.getenv("SONATYPE_TOKEN");

        // Priority 1: IQ Server
        if (iqUrl != null && !iqUrl.isBlank() && iqUser != null && iqToken != null) {
            log.info("[Client] IQ_SERVER_URL is set — using SonatypeClient (IQ Server).");
            return new SonatypeClient(objectMapper);
        }

        // Priority 2: OSS Index (fallback)
        log.info("[Client] IQ_SERVER_URL not set — using OssIndexClient (OSS Index fallback).");
        return new OssIndexClient(objectMapper);
    }
}
