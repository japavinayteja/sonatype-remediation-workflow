package com.ibm.remediation.executor;

import com.ibm.remediation.model.DependencyUpgrade;
import com.ibm.remediation.model.OwnershipClassification;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Component
public class PatchExecutor {
    private static final Logger log = LoggerFactory.getLogger(PatchExecutor.class);

    public boolean executePatch(File pomFile, DependencyUpgrade upgrade) {
        log.info("Executing surgical patch on {} for upgrade: {}", pomFile.getAbsolutePath(), upgrade);
        try {
            String content = Files.readString(pomFile.toPath(), StandardCharsets.UTF_8);
            String modifiedContent = null;

            if (upgrade.getOwnership() == OwnershipClassification.DIRECT_PROPERTY) {
                String propName = upgrade.getPropertyName();
                if (propName != null && !propName.isEmpty()) {
                    // Match <propName>currentValue</propName> with any whitespace
                    Pattern pattern = Pattern.compile("(<" + Pattern.quote(propName) + ">)[^<]*(</" + Pattern.quote(propName) + ">)");
                    Matcher matcher = pattern.matcher(content);
                    if (matcher.find()) {
                        modifiedContent = matcher.replaceFirst("$1" + Matcher.quoteReplacement(upgrade.getTargetVersion()) + "$2");
                        log.info("Surgically updated property <{}> to {}", propName, upgrade.getTargetVersion());
                    }
                }
            } else if (upgrade.getOwnership() == OwnershipClassification.DIRECT_LITERAL) {
                String g = upgrade.getOriginalComponent().getGroupId();
                String a = upgrade.getOriginalComponent().getArtifactId();
                // Match <dependency> block containing groupId and artifactId, and replace its <version>
                Pattern depPattern = Pattern.compile(
                        "(<dependency>(?:(?!</dependency>)[\\s\\S])*?<groupId>" + Pattern.quote(g) + "</groupId>(?:(?!</dependency>)[\\s\\S])*?<artifactId>" + Pattern.quote(a) + "</artifactId>(?:(?!</dependency>)[\\s\\S])*?<version>)[^<]*(</version>(?:(?!</dependency>)[\\s\\S])*?</dependency>)",
                        Pattern.MULTILINE
                );
                Matcher matcher = depPattern.matcher(content);
                if (matcher.find()) {
                    modifiedContent = matcher.replaceFirst("$1" + Matcher.quoteReplacement(upgrade.getTargetVersion()) + "$2");
                    log.info("Surgically updated direct literal dependency {}:{} version to {}", g, a, upgrade.getTargetVersion());
                } else {
                    // Try with artifactId before groupId
                    Pattern depPattern2 = Pattern.compile(
                            "(<dependency>(?:(?!</dependency>)[\\s\\S])*?<artifactId>" + Pattern.quote(a) + "</artifactId>(?:(?!</dependency>)[\\s\\S])*?<groupId>" + Pattern.quote(g) + "</groupId>(?:(?!</dependency>)[\\s\\S])*?<version>)[^<]*(</version>(?:(?!</dependency>)[\\s\\S])*?</dependency>)",
                            Pattern.MULTILINE
                    );
                    Matcher matcher2 = depPattern2.matcher(content);
                    if (matcher2.find()) {
                        modifiedContent = matcher2.replaceFirst("$1" + Matcher.quoteReplacement(upgrade.getTargetVersion()) + "$2");
                        log.info("Surgically updated direct literal dependency {}:{} version to {}", g, a, upgrade.getTargetVersion());
                    }
                }
            } else if (upgrade.getOwnership() == OwnershipClassification.SPRING_BOOT_MANAGED) {
                Pattern parentPattern = Pattern.compile(
                        "(<parent>(?:(?!</parent>)[\\s\\S])*?<groupId>org\\.springframework\\.boot</groupId>(?:(?!</parent>)[\\s\\S])*?<artifactId>spring-boot-starter-parent</artifactId>(?:(?!</parent>)[\\s\\S])*?<version>)[^<]*(</version>(?:(?!</parent>)[\\s\\S])*?</parent>)"
                );
                Matcher matcher = parentPattern.matcher(content);
                if (matcher.find()) {
                    modifiedContent = matcher.replaceFirst("$1" + Matcher.quoteReplacement(upgrade.getTargetVersion()) + "$2");
                    log.info("Surgically updated Spring Boot parent version to {}", upgrade.getTargetVersion());
                }
            }

            if (modifiedContent != null && !modifiedContent.equals(content)) {
                Files.writeString(pomFile.toPath(), modifiedContent, StandardCharsets.UTF_8);
                log.info("POM file successfully modified (surgical text update).");
                return true;
            } else {
                log.warn("Surgical patch pattern not found in {}. No changes made.", pomFile.getName());
            }
        } catch (Exception e) {
            log.error("Failed to surgically patch POM: {}", e.getMessage(), e);
        }
        return false;
    }
}
