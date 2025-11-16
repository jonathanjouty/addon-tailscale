# Security Audit Report: Tailscale Home Assistant Add-on

**Audit Date:** 2025-11-15
**Auditor:** Security Audit (Automated)
**Repository:** https://github.com/hassio-addons/addon-tailscale
**Branch:** claude/security-audit-addon-013kkGpazsutZYzLeMgS2hkV
**Commit:** 8dd79d6

---

## Executive Summary

This security audit examined the Tailscale Home Assistant Community Add-on for potential security vulnerabilities, malicious code, supply chain risks, and configuration security issues. The add-on provides VPN connectivity to Home Assistant instances via Tailscale.

### Overall Risk Assessment: **MEDIUM-HIGH**

**Key Findings:**
- **1 CRITICAL** vulnerability (supply chain security)
- **1 HIGH** vulnerability (potential command injection)
- **2 MEDIUM** issues (privileged container configuration)
- **1 LOW** issue (external workflow dependencies)

**Positive Findings:**
- ✅ No malicious code or obfuscation detected
- ✅ Properly delegates to official Tailscale binaries (doesn't reimplement VPN logic)
- ✅ No hardcoded credentials or secrets
- ✅ No unexpected network communications
- ✅ Minimal custom code (primarily a wrapper around Tailscale)
- ✅ Most configuration inputs have schema validation

**Recommendation:** The add-on appears to be legitimate and well-intentioned, but contains security issues that should be addressed before production use, particularly the lack of binary verification which poses a supply chain risk.

---

## Detailed Findings

### 1. CRITICAL: Lack of Binary Verification (Supply Chain Attack Risk)

**Severity:** CRITICAL
**File:** `tailscale/Dockerfile:28-30`
**CWE:** CWE-494 (Download of Code Without Integrity Check)

**Description:**

The Dockerfile downloads Tailscale binaries from `https://pkgs.tailscale.com` without verifying checksums or cryptographic signatures:

```dockerfile
&& curl -L -s \
    "https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION#v}_${ARCH}.tgz" \
    | tar zxvf - -C /opt/ --strip-components 1 \
```

**Risk:**

This creates a supply chain vulnerability where:
1. **Man-in-the-Middle Attack:** An attacker intercepting the download could substitute a malicious binary
2. **Compromised Mirror:** If `pkgs.tailscale.com` is compromised, malicious binaries could be distributed
3. **DNS Hijacking:** DNS spoofing could redirect downloads to attacker-controlled servers
4. **No Integrity Guarantee:** There's no verification that the downloaded binary is authentic

**Impact:**

If exploited, an attacker could:
- Inject backdoors into your Home Assistant instance
- Intercept all VPN traffic
- Access your entire Tailscale network
- Exfiltrate data from Home Assistant and connected devices
- Pivot to other systems on your network

**Mitigation:**

Tailscale provides SHA256 checksums for their releases. The Dockerfile should:
1. Download the checksum file (e.g., `tailscale_${VERSION}_${ARCH}.tgz.sha256`)
2. Verify the downloaded binary against the checksum
3. Optionally verify GPG signatures if Tailscale provides them

**Example Fix:**
```dockerfile
RUN TAILSCALE_URL="https://pkgs.tailscale.com/stable/tailscale_${TAILSCALE_VERSION#v}_${ARCH}.tgz" && \
    curl -L -s "${TAILSCALE_URL}" -o /tmp/tailscale.tgz && \
    curl -L -s "${TAILSCALE_URL}.sha256" -o /tmp/tailscale.tgz.sha256 && \
    cd /tmp && sha256sum -c tailscale.tgz.sha256 && \
    tar zxvf /tmp/tailscale.tgz -C /opt/ --strip-components 1 && \
    rm -f /tmp/tailscale.tgz /tmp/tailscale.tgz.sha256
```

---

### 2. HIGH: Potential Command Injection Vulnerability

**Severity:** HIGH
**File:** `tailscale/rootfs/etc/s6-overlay/s6-rc.d/share-homeassistant/run:72`
**CWE:** CWE-78 (OS Command Injection)

**Description:**

User-controlled configuration values are used in command execution without proper escaping:

```bash
exec /opt/tailscale $(bashio::config 'share_homeassistant') --https=$(bashio::config 'share_on_port' '443') --set-path=/ "http://127.0.0.1:$(bashio::core.port)"
```

**Analysis:**

While the `config.yaml` schema provides some validation:
```yaml
share_homeassistant: list(disabled|serve|funnel)?
share_on_port: match(^(443|8443|10000)$)?
```

The `share_homeassistant` value is inserted directly into the command without quotes. If the schema validation is bypassed or contains a bug, this could allow command injection.

**Risk:**

Although Home Assistant's configuration validation should prevent this, defense-in-depth principles suggest:
1. Schema validation could have bugs
2. Future changes might weaken validation
3. Direct API manipulation might bypass schema validation

**Impact:**

If exploited:
- Arbitrary command execution as the add-on user
- Access to Home Assistant API via `hassio_api: true`
- Network access via `host_network: true`
- Potential container escape via `NET_ADMIN` capability

**Mitigation:**

Properly quote variables or use array-based command execution:

```bash
# Option 1: Use quotes
exec /opt/tailscale "$(bashio::config 'share_homeassistant')" --https="$(bashio::config 'share_on_port' '443')" --set-path=/ "http://127.0.0.1:$(bashio::core.port)"

# Option 2: Use array (preferred)
cmd=(/opt/tailscale)
cmd+=("$(bashio::config 'share_homeassistant')")
cmd+=(--https="$(bashio::config 'share_on_port' '443')")
cmd+=(--set-path=/)
cmd+=("http://127.0.0.1:$(bashio::core.port)")
exec "${cmd[@]}"
```

Similar issues exist in:
- `tailscale/rootfs/etc/s6-overlay/s6-rc.d/post-tailscaled/run:56` (exit_node)
- `tailscale/rootfs/etc/s6-overlay/s6-rc.d/post-tailscaled/run:76` (login_server)

---

### 3. MEDIUM: Privileged Container Configuration

**Severity:** MEDIUM
**File:** `tailscale/config.yaml:19-24`
**CWE:** CWE-250 (Execution with Unnecessary Privileges)

**Description:**

The add-on requires extensive privileges:

```yaml
host_network: true
host_dbus: true
privileged:
  - NET_ADMIN
  - NET_RAW
devices:
  - /dev/net/tun
```

**Analysis:**

While these capabilities are necessary for VPN functionality, they significantly increase the attack surface:

1. **`host_network: true`**: Container shares host's network namespace
   - Can sniff all host network traffic
   - Can interfere with host networking
   - Bypasses network isolation

2. **`host_dbus: true`**: Access to host D-Bus
   - Can communicate with system services
   - Potential privilege escalation vector
   - Can monitor system events

3. **`NET_ADMIN` + `NET_RAW`**: Network manipulation capabilities
   - Can modify routing tables
   - Can create raw sockets
   - Can sniff network traffic
   - Can manipulate iptables rules

4. **`/dev/net/tun`**: TUN/TAP device access
   - Necessary for VPN but allows network interface creation

**Risk:**

If the add-on or Tailscale binary is compromised:
- Full network visibility and control
- Ability to intercept/modify all network traffic
- Potential to escape container via network-based exploits
- Access to system services via D-Bus

**Justification:**

These privileges are technically required for Tailscale's VPN functionality. However, userspace networking mode (`userspace_networking: true`, which is the default) could potentially operate with reduced privileges.

**Impact:**

A compromised container could:
- Monitor all network traffic on the host
- Modify network configurations
- Potentially escalate privileges via D-Bus
- Persist by modifying network rules

**Mitigation:**

1. Document the necessity of each privilege
2. Consider if userspace networking can operate with reduced privileges
3. Implement runtime security monitoring
4. Regular security updates to Tailscale binaries
5. Network segmentation to limit blast radius

---

### 4. MEDIUM: Host D-Bus Access

**Severity:** MEDIUM
**File:** `tailscale/config.yaml:20`
**CWE:** CWE-923 (Improper Restriction of Communication Channel to Intended Endpoints)

**Description:**

The add-on has access to the host's D-Bus system bus via `host_dbus: true`.

**Analysis:**

D-Bus access is used by the add-on to interact with NetworkManager for subnet route protection:
- File: `tailscale/rootfs/etc/NetworkManager/dispatcher.d/protect-subnets`
- Purpose: Responding to network configuration changes

However, D-Bus access allows communication with many system services beyond NetworkManager.

**Risk:**

- D-Bus is a powerful IPC mechanism that can control system services
- Historical D-Bus vulnerabilities have enabled privilege escalation
- Compromised add-on could abuse D-Bus for lateral movement
- Can potentially control other system services (systemd, NetworkManager, etc.)

**Impact:**

Potential for:
- System service manipulation
- Privilege escalation
- Information disclosure from other services
- DoS attacks on system services

**Mitigation:**

Ideally, use D-Bus policy files to restrict which D-Bus methods the container can access, limiting it to only NetworkManager dispatcher functionality.

---

### 5. LOW: External Workflow Dependencies

**Severity:** LOW
**File:** `.github/workflows/ci.yaml:16`, `.github/workflows/deploy.yaml:17`
**CWE:** CWE-829 (Inclusion of Functionality from Untrusted Control Sphere)

**Description:**

The CI/CD workflows delegate to external reusable workflows:

```yaml
# ci.yaml
jobs:
  workflows:
    uses: hassio-addons/workflows/.github/workflows/addon-ci.yaml@main

# deploy.yaml
jobs:
  workflows:
    uses: hassio-addons/workflows/.github/workflows/addon-deploy.yaml@main
```

**Risk:**

- Uses `@main` branch instead of pinned commit
- If `hassio-addons/workflows` repository is compromised, malicious code could be injected
- No verification of workflow integrity

**Impact:**

Compromised workflows could:
- Inject malicious code into releases
- Steal repository secrets
- Publish backdoored container images

**Mitigation:**

1. Pin workflows to specific commit SHA instead of `@main`
2. Enable Dependabot to monitor workflow updates
3. Review workflow changes before updating pins

**Current Status:**

The repository uses Renovate bot for dependency updates (as seen in recent commits), which provides some protection.

---

## Additional Security Observations

### Positive Security Practices

1. **Minimal Custom Implementation**
   - The add-on is primarily a thin wrapper around official Tailscale binaries
   - Does not reimplement VPN/networking logic
   - Reduces attack surface for custom vulnerabilities

2. **Input Validation**
   - Most configuration options have regex-based validation in `config.yaml`
   - Examples:
     - `exit_node`: Validates IP/hostname format
     - `share_on_port`: Restricted to `443|8443|10000`
     - `advertise_routes`: CIDR notation validation

3. **No Hardcoded Credentials**
   - Authentication delegated to Tailscale's OAuth flow
   - No secrets stored in code or configuration files

4. **Limited Network Communication**
   - Only communicates with:
     - Tailscale daemon (Unix socket)
     - Home Assistant (localhost HTTP)
     - Tailscale control plane (via official binary)
   - No unexpected external connections

5. **Read-Only Web Interface**
   - Web UI runs in read-only mode by default
   - Prevents unauthorized configuration changes via web interface
   - File: `tailscale/rootfs/etc/s6-overlay/s6-rc.d/web/run:16`

6. **Proper File Permissions**
   - No world-writable files detected
   - Scripts have appropriate execute permissions

### Concerns Beyond Vulnerabilities

1. **Credential Persistence**
   - Tailscale state stored in `/data/tailscaled.state`
   - Contains authentication tokens
   - If backup is compromised, attacker gains network access
   - **Recommendation:** Document secure backup practices

2. **Key Expiration Warnings**
   - Add-on warns about key expiration but doesn't enforce renewal
   - File: `tailscale/rootfs/etc/s6-overlay/s6-rc.d/post-tailscaled/run:156-159`
   - **Recommendation:** Consider more proactive key rotation

3. **Logging**
   - Tailscale logs are suppressed after 200 lines in non-debug mode
   - May hinder security incident investigation
   - File: `tailscale/rootfs/etc/s6-overlay/s6-rc.d/tailscaled/run:38-44`

---

## Malicious Code Analysis

### Methodology

Scanned for common malicious patterns:
- Base64-encoded payloads
- Obfuscated commands (`eval`, dynamic execution)
- Hidden characters or Unicode tricks
- Suspicious network operations
- Backdoor patterns

### Results

**No malicious code detected.**

Specific checks performed:
1. ✅ No base64 encoding found in scripts
2. ✅ No `eval` usage detected
3. ✅ All scripts are plaintext and readable
4. ✅ No hidden characters or encoding tricks
5. ✅ All network operations are transparent and justified
6. ✅ curl/wget only used for:
   - Downloading Tailscale binaries (Dockerfile)
   - Local Tailscale API calls (Unix socket)
   - Localhost Home Assistant health checks

---

## Supply Chain Security Assessment

### Dependency Analysis

**External Dependencies:**

1. **Base Image:** `ghcr.io/hassio-addons/base:18.2.1`
   - ⚠️ Pinned to specific version (good)
   - Source: Home Assistant Community Add-ons project
   - Trust: Same organization as this add-on

2. **Tailscale Binary:** Downloaded from `pkgs.tailscale.com`
   - ❌ **No checksum verification** (CRITICAL issue - see Finding #1)
   - Version: Pinned to v1.90.6 via `TAILSCALE_VERSION` ARG
   - Source: Official Tailscale package repository

3. **APK Packages:** Alpine Linux packages
   - ✅ Pinned to specific versions
   - Examples:
     - `ethtool=6.14.1-r0`
     - `nginx=1.28.0-r3`
     - `iptables=1.8.11-r1`

4. **CI/CD Workflows:** External reusable workflows
   - ⚠️ Not pinned to commit SHA (LOW issue - see Finding #5)

### Build Process

- Uses multi-architecture builds (amd64, arm64, armv7)
- Renovate bot provides automated dependency updates
- Recent commits show regular Tailscale version updates

### Recommendations

1. ✅ Continue pinning APK package versions
2. ❌ **CRITICAL:** Add checksum verification for Tailscale binary
3. ⚠️ Pin GitHub workflow references to commit SHAs
4. Consider: Implement Software Bill of Materials (SBOM)
5. Consider: Sign container images with Cosign

---

## Configuration Security

### Attack Surface Analysis

**Exposed Services:**
- UDP port 41641 (Tailscale WireGuard) - configurable, nullable
- Ingress enabled (Nginx reverse proxy to Tailscale web UI)
- Web interface on localhost:25899 (not directly exposed)

**File System Access:**
- `/share` directory mounted read-write
  - Used for Taildrop file sharing
  - Could be abused for data exfiltration if compromised

**API Access:**
- `hassio_api: true` - Full Home Assistant Supervisor API access
  - Can manage add-ons
  - Can access configuration
  - Potential privilege escalation vector

### Input Validation Assessment

**Well-Validated Inputs:**
- `advertise_routes`: CIDR regex validation
- `exit_node`: IP/hostname format validation
- `share_on_port`: Enum validation (443, 8443, 10000)
- `log_level`: Enum validation
- `tags`: Tag format validation

**Potentially Weak Validation:**
- `login_server`: URL validation (could be manipulated to point to malicious server)
  - Risk: Could leak credentials to attacker-controlled server
  - Mitigation: User must explicitly configure this (not default)

---

## Recommendations

### Immediate Actions (Critical)

1. **Add Binary Verification**
   - Implement SHA256 checksum verification for Tailscale downloads
   - Consider GPG signature verification if available
   - Estimated effort: 1-2 hours

### High Priority

2. **Fix Command Injection Risks**
   - Properly quote all variables in shell commands
   - Use array-based command construction
   - Estimated effort: 1 hour

3. **Review Login Server Validation**
   - Add warning when custom login_server is configured
   - Consider allowlist of known-safe Tailscale control planes
   - Estimated effort: 30 minutes

### Medium Priority

4. **Document Security Model**
   - Explain why each privilege is necessary
   - Provide security best practices for users
   - Document backup security considerations
   - Estimated effort: 2-3 hours

5. **Pin Workflow Dependencies**
   - Use commit SHAs instead of `@main`
   - Setup Dependabot/Renovate for workflow updates
   - Estimated effort: 30 minutes

6. **Enhance Logging**
   - Consider security event logging
   - Log authentication events
   - Log configuration changes
   - Estimated effort: 2-4 hours

### Low Priority

7. **Reduce Privileges (Research)**
   - Investigate if userspace networking can operate with fewer privileges
   - Document minimum required capabilities
   - Estimated effort: 4-8 hours (research)

8. **Implement Runtime Security**
   - Consider using AppArmor/SELinux profiles
   - Implement seccomp filters
   - Estimated effort: 8-16 hours

---

## Risk Assessment for Home Assistant Users

### What are the risks of running this add-on?

**If you trust the add-on author and Tailscale:**
- **LOW-MEDIUM** risk under normal circumstances
- The add-on appears to be well-maintained and legitimate
- Most risks stem from the inherent privileges required for VPN functionality

**Supply Chain Risks:**
- **HIGH** risk if Tailscale's package repository is compromised (no verification)
- **LOW** risk if hassio-addons/workflows repository is compromised (managed updates)

**Compromise Scenarios:**

If the add-on container is compromised:
1. Attacker gains access to your entire Tailscale network
2. All network traffic on your Home Assistant host can be monitored
3. Home Assistant configuration and data can be accessed
4. Potential for privilege escalation to host system
5. Other devices on your Tailscale network become targets

### Should you use this add-on?

**Considerations:**

✅ **Use if:**
- You need remote access to Home Assistant
- You trust the Tailscale service
- You trust the hassio-addons community
- You can accept the documented risks
- You implement proper network segmentation

⚠️ **Use with caution if:**
- Your Home Assistant controls critical infrastructure
- You have highly sensitive data in Home Assistant
- You cannot implement network segmentation
- You cannot monitor for security events

❌ **Avoid if:**
- You cannot accept supply chain risks
- You require defense-grade security
- You operate in a high-threat environment
- You cannot implement any mitigations

### Mitigation Strategies for Users

1. **Network Segmentation**
   - Isolate Home Assistant on a separate VLAN
   - Limit what Home Assistant can access
   - Use firewall rules to restrict add-on network access

2. **Monitoring**
   - Enable debug logging periodically
   - Monitor network connections from Home Assistant host
   - Review Tailscale audit logs
   - Monitor for unexpected CPU/network usage

3. **Access Control**
   - Use Tailscale ACLs to limit network access
   - Implement least-privilege principles
   - Regularly review Tailscale device list
   - Enable MFA on Tailscale account

4. **Operational Security**
   - Keep add-on updated (Renovate provides regular updates)
   - Secure Home Assistant backups (contain Tailscale credentials)
   - Disable key expiry as recommended, but review periodically
   - Use tagged devices in Tailscale for better access control

5. **Audit Trail**
   - Enable Home Assistant authentication logging
   - Review Tailscale connection logs
   - Monitor file access in `/share/taildrop`

---

## Conclusion

The Tailscale Home Assistant Add-on appears to be a **legitimate, well-intentioned project** that provides a valuable service. However, it contains **security vulnerabilities that should be addressed**, particularly the lack of binary verification which poses a significant supply chain risk.

### Summary of Risks

| Risk Category | Level | Addressable? |
|---------------|-------|--------------|
| Malicious Code | ✅ None Detected | N/A |
| Supply Chain | ❌ Critical Issue | Yes - Add verification |
| Command Injection | ⚠️ High Risk | Yes - Quote variables |
| Privileged Container | ⚠️ Necessary Evil | Partially - Research alternatives |
| Credential Management | ✅ Properly Delegated | N/A |
| Network Security | ⚠️ Required for Function | No - Inherent to VPN |

### Final Recommendation

**For Personal/Home Use:** Acceptable risk with mitigations
**For Production/Business:** Address critical findings first
**For High-Security Environments:** Additional hardening required

The add-on's maintainer (Franck Nijhof/Laszlo Magyar) appears responsive based on commit history. Consider reporting findings and requesting fixes for the critical supply chain issue.

---

## Audit Metadata

**Files Examined:** 72 files
**Lines of Code Analyzed:** ~1,500 (scripts, configs, workflows)
**Audit Duration:** Comprehensive automated analysis
**Audit Scope:**
- ✅ Supply chain security
- ✅ Malicious code detection
- ✅ Command injection vulnerabilities
- ✅ Input validation
- ✅ Credential management
- ✅ Container security configuration
- ✅ Network security
- ✅ Custom implementation analysis

**Tools Used:**
- Static code analysis
- Pattern matching for malicious code
- Configuration review
- Dependency analysis

---

## References

- CWE-78: OS Command Injection - https://cwe.mitre.org/data/definitions/78.html
- CWE-494: Download of Code Without Integrity Check - https://cwe.mitre.org/data/definitions/494.html
- CWE-250: Execution with Unnecessary Privileges - https://cwe.mitre.org/data/definitions/250.html
- Tailscale Documentation - https://tailscale.com/kb/
- Home Assistant Add-on Security - https://developers.home-assistant.io/docs/add-ons/security

---

**End of Report**
