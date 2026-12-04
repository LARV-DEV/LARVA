---
name: cloud-security-audit
description: "Invoke this skill to assess cloud platform security (AWS, Azure, GCP), Kubernetes cluster configurations, container escapes, IAM permissions, and metadata service exposures."
---

# cloud-security-audit: Cloud & Container Security Posture Assessment

This skill guides the agent in identifying cloud infrastructure weaknesses, IAM misconfigurations, container breakout vectors, and metadata service exposures under authorized scopes.

## Operational Boundaries & Hard Gates

1. **Explicit Cloud Scope**: Verify that cloud account IDs, subscriptions, or cluster endpoints are within the authorized assessment contract.
2. **No Data Tampering**: Never alter cloud storage object permissions, KMS keys, or IAM role boundaries. Only read and verify configurations.
3. **No Crypto-Mining or Load Generation**: Never spin up computing instances or deploy unauthorized containers.

---

## Methodology & Workflow

### 1. Cloud Instance Metadata Service (IMDS) Auditing
Test for Server-Side Request Forgery (SSRF) reaching instance metadata:
- **AWS IMDSv1 vs IMDSv2**:
  - IMDSv1 (Vulnerable to simple GET):
    ```bash
    curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
    ```
  - IMDSv2 (Requires PUT token header):
    ```bash
    TOKEN=$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
    curl -s -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/
    ```
- **Azure & GCP Metadata**:
  - Azure: `curl -H "Metadata:true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01"`
  - GCP: `curl -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/"`

### 2. Kubernetes & Container Posture
- **Service Account Token Exposure**:
  Check for default mounted tokens inside containers:
  ```bash
  ls -la /var/run/secrets/kubernetes.io/serviceaccount/
  # Read namespace and token
  cat /var/run/secrets/kubernetes.io/serviceaccount/namespace
  ```
- **Kubelet & API Server Anonymous Access**:
  Audit if port 10250 (Kubelet) or 6443 (API Server) allows anonymous access (`system:anonymous`).
- **Privileged Containers & Host Mounts**:
  Check if container runs in privileged mode or has access to the host docker socket:
  ```bash
  ls -la /var/run/docker.sock
  capsh --print
  ```

### 3. Cloud Storage & Bucket Exposure
- Identify public read/write permissions on AWS S3, Azure Blob, or Google Cloud Storage.
- Verify whether bucket policies enforce HTTPS only (`aws:SecureTransport: true`).

---

## Blue Team Hardening & Remediation

1. **Enforce IMDSv2**: Require token-based metadata access and set hop-limit to 1:
   ```bash
   aws ec2 modify-instance-metadata-options --instance-id <ID> --http-tokens required --http-put-response-hop-limit 1
   ```
2. **Kubernetes Least Privilege**:
   - Set `automountServiceAccountToken: false` on pods that do not interact with the Kubernetes API.
   - Enforce Pod Security Standards (`baseline` or `restricted`) to prevent privileged containers and hostPath mounts.
3. **Cloud Custodian / Open Policy Agent (OPA)**:
   - Deploy automated policy enforcement to auto-remediate public buckets and unrestricted security groups (`0.0.0.0/0`).
