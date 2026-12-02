# Sample Vulnerable Service

> ⚠️ **Notice**: This repository intentionally contains known vulnerable dependencies for testing and evaluation purposes. **Do not use this codebase in production.**

---

## Purpose

This repository was created specifically as a test target for the **Sonatype Vulnerability Remediation Workflow** (`sonatype-remediation-workflow`).

It provides a lightweight Spring Boot service with intentionally introduced vulnerabilities across common Maven dependency declaration patterns to test and validate the below end-to-end capabilities of the workflow:

- Vulnerability scanning and identification
- Dependency ownership classification
- Surgical pom.xml patching
- Automated build validation (mvn clean verify)
- Pull request generation

---

## Vulnerability Categories & Locations in `pom.xml`

The vulnerabilities are introduced across 3 distinct declaration categories in [`pom.xml`](pom.xml):

### 1. Property-Managed (`DIRECT_PROPERTY`)
* **Location in POM**: `<properties>` tag (`<log4j2.version>2.14.1</log4j2.version>`)
* **Dependency**: `org.apache.logging.log4j:log4j-core`
* **Vulnerability**: CVE-2021-44228 (Log4Shell)
* **Remediation Target**: The workflow updates the `<log4j2.version>` property value directly.

### 2. Direct Literal (`DIRECT_LITERAL`)
* **Location in POM**: `<dependencies>` block with an explicit `<version>` tag
* **Dependency**: `org.apache.commons:commons-compress` (`1.20`)
* **Vulnerability**: CVE-2021-35515 (Denial of Service)
* **Remediation Target**: The workflow updates the `<version>1.20</version>` element inside the `<dependency>` tag.

### 3. Direct Literal Utility (`DIRECT_LITERAL`)
* **Location in POM**: `<dependencies>` block with an explicit `<version>` tag
* **Dependency**: `commons-io:commons-io` (`2.6`)
* **Vulnerability**: CVE-2021-29425 (Path Traversal)
* **Remediation Target**: The workflow updates the `<version>2.6</version>` element inside the `<dependency>` tag.

---

## How to Test and Run the Application

### 1. Build and Run Tests
Run the Maven test suite to verify dependencies and compile the code:
```bash
./mvnw clean verify
```

### 2. Run the Application
Start the Spring Boot application locally:
```bash
./mvnw spring-boot:run
```
