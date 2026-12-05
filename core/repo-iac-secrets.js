import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_MAX_FILES = 500;
const DEFAULT_MAX_FILE_BYTES = 512 * 1024; // 512 KiB

const IGNORED_DIRS = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  '.next',
  '.nuxt',
  '.venv',
  'venv',
  '__pycache__',
  'coverage',
  '.terraform'
]);

const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.svg',
  '.pdf', '.zip', '.tar', '.gz', '.bz2', '.7z', '.rar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf',
  '.mp3', '.mp4', '.webm', '.avi', '.mov',
  '.exe', '.dll', '.so', '.dylib', '.bin', '.wasm', '.pyc', '.class', '.jar'
]);

function maskValue(raw) {
  const s = String(raw || '');
  if (!s) return '***';
  if (s.length <= 8) return `${s.slice(0, 2)}***`;
  return `${s.slice(0, 4)}****${s.slice(-4)}`;
}

function maskLineSnippet(lineText, secretMatches = []) {
  let masked = String(lineText || '');
  for (const secret of secretMatches) {
    if (!secret) continue;
    masked = masked.split(secret).join(maskValue(secret));
  }
  if (masked.length > 180) {
    masked = `${masked.slice(0, 177)}...`;
  }
  return masked.trim();
}

const SECRET_RULES = [
  {
    id: 'secret-aws-access-key',
    severity: 'CRITICAL',
    cwe: 'CWE-798',
    title: 'Hardcoded AWS Access Key ID',
    detail: 'Detected an AWS IAM Access Key ID (AKIA...) committed in source or configuration.',
    remediation: 'Revoke and rotate the exposed AWS key immediately in IAM and move credentials to AWS Secrets Manager or environment variables.',
    regex: /\b(AKIA[0-9A-Z]{16})\b/g
  },
  {
    id: 'secret-github-token',
    severity: 'CRITICAL',
    cwe: 'CWE-798',
    title: 'Hardcoded GitHub Personal Access / Fine-Grained Token',
    detail: 'Detected a GitHub access token (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_) in repository files.',
    remediation: 'Revoke the GitHub token immediately in Developer Settings and use short-lived GitHub Actions GITHUB_TOKEN or OIDC federation.',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/g
  },
  {
    id: 'secret-stripe-live-key',
    severity: 'CRITICAL',
    cwe: 'CWE-798',
    title: 'Hardcoded Stripe Live Secret Key',
    detail: 'Detected a Stripe live secret key (sk_live_...) in repository files.',
    remediation: 'Roll the Stripe secret key immediately in the Stripe Dashboard and store secrets outside version control.',
    regex: /\b(sk_live_[0-9A-Za-z]{16,})\b/g
  },
  {
    id: 'secret-google-api-key',
    severity: 'HIGH',
    cwe: 'CWE-798',
    title: 'Hardcoded Google API Key',
    detail: 'Detected a Google Cloud / Firebase API key (AIza...) in repository files.',
    remediation: 'Restrict or rotate the Google API key in Google Cloud Console and inject configuration via runtime environment variables.',
    regex: /\b(AIza[0-9A-Za-z\-_]{35})\b/g
  },
  {
    id: 'secret-slack-token',
    severity: 'HIGH',
    cwe: 'CWE-798',
    title: 'Hardcoded Slack API Token',
    detail: 'Detected a Slack token (xoxb-/xoxp-/xoxa-/xoxr-/xoxs-) in repository files.',
    remediation: 'Revoke the Slack token in Slack App settings and move it to an encrypted secrets manager.',
    regex: /\b(xox[baprs]-[0-9A-Za-z-]{10,})\b/g
  },
  {
    id: 'secret-private-key',
    severity: 'CRITICAL',
    cwe: 'CWE-321',
    title: 'Embedded Private Key Material',
    detail: 'Detected a PEM/OpenSSH private key header committed in the repository.',
    remediation: 'Remove the private key from Git history, rotate the keypair/certificate, and store keys in KMS or a secrets vault.',
    regex: /(-----BEGIN\s+(?:RSA\s+|EC\s+|DSA\s+|OPENSSH\s+|PGP\s+)?PRIVATE\s+KEY-----)/g,
    customMask: (line) => line.replace(/-----BEGIN[^-]+-----.*$/, '-----BEGIN PRIVATE KEY----- [REDACTED]')
  },
  {
    id: 'secret-db-connection-string',
    severity: 'HIGH',
    cwe: 'CWE-798',
    title: 'Database Connection String with Embedded Password',
    detail: 'Detected a database or broker URI containing an inline cleartext password.',
    remediation: 'Remove inline passwords from connection URIs and inject credentials via environment variables or IAM database authentication.',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?):\/\/[^:\s/@"'`]+:([^@\s/"'`$]{3,})@[^\s/"'`]+/gi,
    captureGroup: 1
  }
];

function isPlaceholderSecret(val) {
  const s = String(val || '').trim();
  return !s || /^\$\{[^}]+\}$/.test(s) || /^<[A-Z0-9_]+>$/.test(s) || /^\*+$/.test(s);
}

function scanSecretsInLines(relFile, lines, findings) {
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const lineNum = idx + 1;
    for (const rule of SECRET_RULES) {
      rule.regex.lastIndex = 0;
      const matches = [];
      let m;
      while ((m = rule.regex.exec(line)) !== null) {
        const secretVal = rule.captureGroup ? m[rule.captureGroup] : m[1] || m[0];
        if (!isPlaceholderSecret(secretVal)) {
          matches.push(secretVal);
        }
        if (m.index === rule.regex.lastIndex) rule.regex.lastIndex++;
      }
      if (matches.length > 0) {
        const snippetMasked = rule.customMask
          ? rule.customMask(line)
          : maskLineSnippet(line, matches);
        findings.push({
          id: rule.id,
          category: 'secrets',
          severity: rule.severity,
          file: relFile,
          line: lineNum,
          title: rule.title,
          detail: rule.detail,
          cwe: rule.cwe,
          remediation: rule.remediation,
          snippetMasked
        });
      }
    }
  }
}

function isDockerfile(fileName) {
  const lower = fileName.toLowerCase();
  return lower === 'dockerfile' || lower.startsWith('dockerfile.') || lower.endsWith('.dockerfile');
}

function scanDockerfileLines(relFile, lines, findings) {
  let hasFrom = false;
  let lastUser = null;
  let lastUserLine = 1;

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const trimmed = line.trim();
    const lineNum = idx + 1;
    if (!trimmed || trimmed.startsWith('#')) continue;

    // FROM ...:latest or FROM without tag
    const fromMatch = trimmed.match(/^FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+\S+)?/i);
    if (fromMatch) {
      hasFrom = true;
      const imageRef = fromMatch[1];
      if (!imageRef.includes('@sha256:') && (/:latest$/i.test(imageRef) || (!imageRef.includes(':') && imageRef.toLowerCase() !== 'scratch'))) {
        findings.push({
          id: 'iac-docker-latest-tag',
          category: 'dockerfile',
          severity: 'MEDIUM',
          file: relFile,
          line: lineNum,
          title: 'Unpinned or :latest Docker Base Image',
          detail: `Dockerfile uses unpinned base image "${imageRef}" without an immutable version tag or SHA-256 digest.`,
          cwe: 'CWE-1104',
          remediation: 'Pin Docker base images to an explicit version tag and SHA-256 digest (e.g., node:24-alpine@sha256:...).',
          snippetMasked: trimmed.slice(0, 160)
        });
      }
    }

    // USER tracking
    const userMatch = trimmed.match(/^USER\s+([^\s:]+)/i);
    if (userMatch) {
      lastUser = userMatch[1].toLowerCase();
      lastUserLine = lineNum;
    }

    // ADD http://...
    if (/^ADD\s+http:\/\//i.test(trimmed)) {
      findings.push({
        id: 'iac-docker-add-http',
        category: 'dockerfile',
        severity: 'HIGH',
        file: relFile,
        line: lineNum,
        title: 'Dockerfile ADD Over Cleartext HTTP',
        detail: 'Dockerfile fetches remote content via cleartext http:// using ADD without integrity verification.',
        cwe: 'CWE-829',
        remediation: 'Use HTTPS (curl/wget with checksum verification) instead of ADD over cleartext http://.',
        snippetMasked: trimmed.slice(0, 160)
      });
    }

    // chmod 777
    if (/\bchmod\s+(?:-[A-Za-z]+\s+)*0?777\b/.test(trimmed)) {
      findings.push({
        id: 'iac-docker-chmod-777',
        category: 'dockerfile',
        severity: 'HIGH',
        file: relFile,
        line: lineNum,
        title: 'World-Writable Permissions (chmod 777) in Dockerfile',
        detail: 'Dockerfile grants world-readable/writable/executable permissions (777) inside the container image.',
        cwe: 'CWE-732',
        remediation: 'Apply least-privilege permissions (e.g., chmod 750 or 640) owned by the non-root application user.',
        snippetMasked: trimmed.slice(0, 160)
      });
    }

    // ENV with secret-like variable names & literal values
    const envMatch = trimmed.match(/^ENV\s+([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|ACCESS_KEY|PRIVATE_KEY|TOKEN)[A-Z0-9_]*)\s*(?:=|\s)\s*(.+)$/i);
    if (envMatch) {
      const envVal = envMatch[2].trim().replace(/^["']|["']$/g, '');
      if (envVal && !envVal.startsWith('$') && !isPlaceholderSecret(envVal)) {
        findings.push({
          id: 'iac-docker-env-secret',
          category: 'dockerfile',
          severity: 'HIGH',
          file: relFile,
          line: lineNum,
          title: `Secret-Like ENV Variable (${envMatch[1]}) Baked Into Dockerfile`,
          detail: `Dockerfile sets sensitive ENV variable "${envMatch[1]}" directly in image layer metadata.`,
          cwe: 'CWE-798',
          remediation: 'Pass secrets at container runtime or via Docker BuildKit --mount=type=secret rather than ENV.',
          snippetMasked: `ENV ${envMatch[1]}=${maskValue(envVal)}`
        });
      }
    }
  }

  if (hasFrom && (lastUser === 'root' || lastUser === '0' || lastUser === null)) {
    findings.push({
      id: lastUser === null ? 'iac-docker-missing-user' : 'iac-docker-root-user',
      category: 'dockerfile',
      severity: 'MEDIUM',
      file: relFile,
      line: lastUser === null ? 1 : lastUserLine,
      title: lastUser === null ? 'Dockerfile Missing Non-Root USER Instruction' : 'Dockerfile Runs Container as Root (USER root)',
      detail: lastUser === null
        ? 'Dockerfile does not switch to a non-root USER, causing the container to run as root by default.'
        : 'Dockerfile explicitly configures the final container stage to run as root.',
      cwe: 'CWE-250',
      remediation: 'Create a dedicated unprivileged user and add a final USER <non-root-uid> instruction.',
      snippetMasked: lastUser === null ? 'Missing USER instruction' : lines[lastUserLine - 1].trim()
    });
  }
}

function scanKubernetesLines(relFile, content, lines, findings) {
  const looksLikeK8s = /^\s*apiVersion\s*:/m.test(content) && (/^\s*kind\s*:/m.test(content) || /\bcontainers\s*:/m.test(content));
  if (!looksLikeK8s) return;

  const k8sChecks = [
    {
      id: 'iac-k8s-privileged',
      severity: 'CRITICAL',
      cwe: 'CWE-250',
      title: 'Kubernetes Privileged Container Enabled',
      detail: 'Container securityContext sets privileged: true, granting host-equivalent kernel capabilities.',
      remediation: 'Set securityContext.privileged: false and drop unnecessary Linux capabilities.',
      regex: /^\s*privileged\s*:\s*true\b/i
    },
    {
      id: 'iac-k8s-allow-priv-escalation',
      severity: 'HIGH',
      cwe: 'CWE-250',
      title: 'Kubernetes allowPrivilegeEscalation Enabled',
      detail: 'Container securityContext permits privilege escalation via setuid binaries or exec.',
      remediation: 'Set securityContext.allowPrivilegeEscalation: false.',
      regex: /^\s*allowPrivilegeEscalation\s*:\s*true\b/i
    },
    {
      id: 'iac-k8s-run-as-root',
      severity: 'MEDIUM',
      cwe: 'CWE-250',
      title: 'Kubernetes runAsNonRoot Disabled',
      detail: 'Manifest explicitly sets runAsNonRoot: false, allowing containers to execute as UID 0.',
      remediation: 'Set securityContext.runAsNonRoot: true and specify an explicit non-zero runAsUser.',
      regex: /^\s*runAsNonRoot\s*:\s*false\b/i
    },
    {
      id: 'iac-k8s-host-network',
      severity: 'HIGH',
      cwe: 'CWE-284',
      title: 'Kubernetes Pod hostNetwork Enabled',
      detail: 'Pod shares the host network namespace (hostNetwork: true), bypassing network policies and exposing node listeners.',
      remediation: 'Set hostNetwork: false unless strictly required by CNI/node daemonsets.',
      regex: /^\s*hostNetwork\s*:\s*true\b/i
    },
    {
      id: 'iac-k8s-host-pid',
      severity: 'HIGH',
      cwe: 'CWE-250',
      title: 'Kubernetes Pod hostPID Enabled',
      detail: 'Pod shares the host PID namespace (hostPID: true), exposing host processes to container inspection.',
      remediation: 'Set hostPID: false in the Pod specification.',
      regex: /^\s*hostPID\s*:\s*true\b/i
    },
    {
      id: 'iac-k8s-writable-rootfs',
      severity: 'MEDIUM',
      cwe: 'CWE-732',
      title: 'Kubernetes Writable Root Filesystem',
      detail: 'Container securityContext sets readOnlyRootFilesystem: false, permitting runtime binary tampering.',
      remediation: 'Set readOnlyRootFilesystem: true and mount emptyDir volumes for ephemeral write paths.',
      regex: /^\s*readOnlyRootFilesystem\s*:\s*false\b/i
    }
  ];

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    if (line.trim().startsWith('#')) continue;
    for (const chk of k8sChecks) {
      if (chk.regex.test(line)) {
        findings.push({
          id: chk.id,
          category: 'kubernetes',
          severity: chk.severity,
          file: relFile,
          line: idx + 1,
          title: chk.title,
          detail: chk.detail,
          cwe: chk.cwe,
          remediation: chk.remediation,
          snippetMasked: line.trim().slice(0, 160)
        });
      }
    }
  }
}

const SENSITIVE_TF_PORTS = new Set([22, 3389, 5432, 3306, 6379]);

function scanTerraformLines(relFile, lines, findings) {
  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    const trimmed = line.trim();
    const lineNum = idx + 1;
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith('//')) continue;

    // publicly_accessible = true
    if (/\bpublicly_accessible\s*=\s*true\b/i.test(trimmed)) {
      findings.push({
        id: 'iac-tf-publicly-accessible',
        category: 'terraform',
        severity: 'HIGH',
        file: relFile,
        line: lineNum,
        title: 'Terraform Resource Configured as Publicly Accessible',
        detail: 'Terraform sets publicly_accessible = true, exposing database/compute instances to the public internet.',
        cwe: 'CWE-284',
        remediation: 'Set publicly_accessible = false and place databases inside private VPC subnets.',
        snippetMasked: trimmed.slice(0, 160)
      });
    }

    // storage_encrypted = false / encrypted = false
    if (/\b(?:storage_encrypted|encrypted)\s*=\s*false\b/i.test(trimmed)) {
      findings.push({
        id: 'iac-tf-unencrypted-storage',
        category: 'terraform',
        severity: 'HIGH',
        file: relFile,
        line: lineNum,
        title: 'Terraform Unencrypted Storage Configuration',
        detail: 'Terraform explicitly disables encryption at rest (storage_encrypted = false / encrypted = false).',
        cwe: 'CWE-311',
        remediation: 'Enable encryption at rest (storage_encrypted = true / encrypted = true) using KMS-managed keys.',
        snippetMasked: trimmed.slice(0, 160)
      });
    }

    // Public S3 ACL
    if (/\bacl\s*=\s*["']public-read(?:-write)?["']/i.test(trimmed)) {
      findings.push({
        id: 'iac-tf-public-s3-acl',
        category: 'terraform',
        severity: 'HIGH',
        file: relFile,
        line: lineNum,
        title: 'Terraform Public S3 Bucket ACL',
        detail: 'Terraform configures an S3 bucket with a public-read or public-read-write ACL.',
        cwe: 'CWE-284',
        remediation: 'Set acl = "private" and attach aws_s3_bucket_public_access_block.',
        snippetMasked: trimmed.slice(0, 160)
      });
    }

    // Open ingress 0.0.0.0/0 or ::/0 — check nearby block lines for sensitive ports (22, 3389, 5432, 3306, 6379)
    if (/["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(trimmed)) {
      const start = Math.max(0, idx - 10);
      const end = Math.min(lines.length - 1, idx + 8);
      const blockText = lines.slice(start, end + 1).join('\n');
      const isIngress = /\b(?:ingress|aws_security_group_rule)\b/i.test(blockText) && !/\btype\s*=\s*["']egress["']/i.test(blockText);
      if (isIngress) {
        const fromMatch = blockText.match(/\bfrom_port\s*=\s*(\d+)/i);
        const toMatch = blockText.match(/\bto_port\s*=\s*(\d+)/i);
        const fromPort = fromMatch ? Number(fromMatch[1]) : null;
        const toPort = toMatch ? Number(toMatch[1]) : fromPort;
        let matchedSensitivePort = null;

        if (fromPort !== null && toPort !== null) {
          for (const p of SENSITIVE_TF_PORTS) {
            if (p >= fromPort && p <= toPort) {
              matchedSensitivePort = p;
              break;
            }
          }
          if (fromPort === 0 && toPort === 0) {
            matchedSensitivePort = 0; // All traffic (-1)
          }
        }

        if (matchedSensitivePort !== null) {
          findings.push({
            id: 'iac-tf-open-ingress-sensitive-port',
            category: 'terraform',
            severity: 'CRITICAL',
            file: relFile,
            line: lineNum,
            title: `Terraform Open 0.0.0.0/0 Ingress on Sensitive Port (${matchedSensitivePort === 0 ? 'ALL' : matchedSensitivePort})`,
            detail: `Security group ingress allows unrestricted internet access (0.0.0.0/0) on sensitive administrative/database port range ${fromPort}-${toPort}.`,
            cwe: 'CWE-284',
            remediation: 'Restrict ingress CIDR blocks to specific trusted VPN/bastion IPs or internal security group IDs.',
            snippetMasked: trimmed.slice(0, 160)
          });
        }
      }
    }
  }
}

function isLikelyBinary(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Safely audits a local repository directory for hardcoded secrets and IaC misconfigurations
 * (Dockerfile, Kubernetes YAML, Terraform .tf).
 *
 * @param {string} repoPath
 * @param {object} [options={}]
 * @returns {{ repoPath: string, filesScanned: number, truncated: boolean, findings: Array<object>, summary: { critical: number, high: number, medium: number, low: number, total: number } }}
 */
export function auditRepositorySecurity(repoPath, options = {}) {
  if (typeof repoPath !== 'string' || !repoPath.trim() || repoPath.includes('\0')) {
    throw new Error('Invalid repository path');
  }
  // Reject explicit parent-traversal segments in raw input
  const rawSegments = repoPath.split(/[\\/]+/);
  if (rawSegments.includes('..')) {
    throw new Error('Path traversal ("..") is not permitted in repoPath');
  }

  const resolvedRoot = path.resolve(repoPath);
  const rootStat = fs.lstatSync(resolvedRoot);
  if (rootStat.isSymbolicLink()) {
    throw new Error('Refusing to scan symlinked repository root');
  }
  if (!rootStat.isDirectory()) {
    throw new Error('Repository path must be a directory');
  }

  const maxFiles = Number.isFinite(Number(options.maxFiles)) && Number(options.maxFiles) > 0
    ? Math.floor(Number(options.maxFiles))
    : DEFAULT_MAX_FILES;
  const maxFileBytes = Number.isFinite(Number(options.maxFileBytes)) && Number(options.maxFileBytes) > 0
    ? Math.floor(Number(options.maxFileBytes))
    : DEFAULT_MAX_FILE_BYTES;

  const findings = [];
  let filesScanned = 0;
  let truncated = false;

  const walk = (dirPath) => {
    if (filesScanned >= maxFiles) {
      truncated = true;
      return;
    }

    let entries;
    try {
      entries = fs.readdirSync(dirPath);
    } catch {
      return;
    }
    entries.sort();

    for (const entryName of entries) {
      if (filesScanned >= maxFiles) {
        truncated = true;
        return;
      }

      const fullPath = path.join(dirPath, entryName);
      // Enforce strict containment inside resolvedRoot
      if (fullPath !== resolvedRoot && !fullPath.startsWith(resolvedRoot + path.sep)) {
        continue;
      }

      let st;
      try {
        st = fs.lstatSync(fullPath);
      } catch {
        continue;
      }

      // Never follow symlinks
      if (st.isSymbolicLink()) {
        continue;
      }

      if (st.isDirectory()) {
        if (IGNORED_DIRS.has(entryName)) continue;
        walk(fullPath);
        continue;
      }

      if (!st.isFile()) continue;
      if (st.size === 0 || st.size > maxFileBytes) continue;

      const ext = path.extname(entryName).toLowerCase();
      if (BINARY_EXTENSIONS.has(ext)) continue;

      let buf;
      try {
        buf = fs.readFileSync(fullPath);
      } catch {
        continue;
      }
      if (isLikelyBinary(buf)) continue;

      filesScanned++;
      const content = buf.toString('utf8');
      const lines = content.split(/\r?\n/);
      const relFile = path.relative(resolvedRoot, fullPath).replace(/\\/g, '/');

      scanSecretsInLines(relFile, lines, findings);

      if (isDockerfile(entryName)) {
        scanDockerfileLines(relFile, lines, findings);
      } else if (ext === '.yml' || ext === '.yaml') {
        scanKubernetesLines(relFile, content, lines, findings);
      } else if (ext === '.tf') {
        scanTerraformLines(relFile, lines, findings);
      }
    }
  };

  walk(resolvedRoot);

  const summary = { critical: 0, high: 0, medium: 0, low: 0, total: findings.length };
  for (const f of findings) {
    const sev = String(f.severity || '').toLowerCase();
    if (sev === 'critical') summary.critical++;
    else if (sev === 'high') summary.high++;
    else if (sev === 'medium') summary.medium++;
    else if (sev === 'low') summary.low++;
  }

  return {
    repoPath: resolvedRoot,
    filesScanned,
    truncated,
    findings,
    summary
  };
}
