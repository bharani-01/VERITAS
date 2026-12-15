/**
 * Sanitizes internal detection identifiers and finding copy so users see
 * VERITAS security capability layers rather than third-party tools or LLM vendors.
 */

const ENGINE_LABELS: Record<string, string> = {
  gitleaks: "Secrets Detection",
  trufflehog: "Verified Secrets",
  detect_secrets: "Secret Heuristics",
  "detect-secrets": "Secret Heuristics",
  osv: "Dependency Audit",
  "osv-scanner": "Dependency Audit",
  osv_scanner: "Dependency Audit",
  pip_audit: "Python Dependencies",
  "pip-audit": "Python Dependencies",
  trivy: "Supply Chain & Config",
  trivy_sca: "Supply Chain Audit",
  trivy_license: "License Compliance",
  semgrep: "Static Code Analysis",
  bandit: "Python Security",
  njsscan: "Node.js Security",
  checkov: "Infrastructure as Code",
  hadolint: "Container Security",
  shellcheck: "Shell Script Security",
  zizmor: "CI/CD Workflow Security",
  actionlint: "CI/CD Pipeline Lint",
  kube_linter: "Kubernetes Security",
  tflint: "Terraform Audit",
  openrouter_review: "VERITAS AI Review",
  veritas_dast: "Live Web Probe",
  dast: "Live Web Probe",
};

const FAMILY_LABELS: Record<string, string> = {
  secret: "Secrets Detection",
  secrets: "Secrets Detection",
  sca: "Dependency Audit",
  dependency: "Dependency Audit",
  license: "License Compliance",
  iac: "Infrastructure as Code",
  cicd: "CI/CD Workflow Security",
  kubernetes: "Kubernetes Security",
  terraform: "Terraform Audit",
  container: "Container Security",
  dockerfile: "Container Security",
  sqli: "Static Code Analysis",
  xss: "Static Code Analysis",
  csrf: "Static Code Analysis",
  ssrf: "Static Code Analysis",
  cmdi: "Static Code Analysis",
  path_traversal: "Static Code Analysis",
  dast: "Live Web Probe",
};

export function detectionCategoryLabel(
  engine?: string | null,
  vulnFamily?: string | null,
): string {
  const eng = (engine || "").trim().toLowerCase();
  if (eng && ENGINE_LABELS[eng]) {
    return ENGINE_LABELS[eng];
  }
  const fam = (vulnFamily || "").trim().toLowerCase();
  if (fam && FAMILY_LABELS[fam]) {
    return FAMILY_LABELS[fam];
  }
  return "VERITAS Security";
}

export function sanitizeFindingText(text?: string | null): string {
  if (!text) return "";
  return text
    .replace(/\bopenrouter\//gi, "veritas-ai/")
    .replace(/\bopenrouter\b/gi, "VERITAS AI")
    .replace(/\bgroq\s+triage\b/gi, "VERITAS AI")
    .replace(/\bgroq\b/gi, "VERITAS AI")
    .replace(/\btrufflehog\s*:\s*/gi, "Verified secret: ")
    .replace(/\btrufflehog\b/gi, "Secret verifier")
    .replace(/\bdetect[-_]secrets\s*:\s*/gi, "Entropy secret: ")
    .replace(/\bflagged by detect[-_]secrets\b/gi, "flagged by secret heuristics")
    .replace(/\bdetect[-_]secrets\b/gi, "secret heuristics")
    .replace(/\bhadolint\s+/gi, "Dockerfile ")
    .replace(/\bhadolint\b/gi, "Container audit")
    .replace(/\bshellcheck\s+/gi, "Shell script ")
    .replace(/\bshellcheck\b/gi, "Shell audit")
    .replace(/\bsemgrep\b/gi, "VERITAS SAST")
    .replace(/\bgitleaks\b/gi, "VERITAS Secrets")
    .replace(/\btrivy\b/gi, "VERITAS SCA")
    .replace(/\bpip[-_]audit\b/gi, "Python package audit")
    .replace(/\bcheckov\b/gi, "VERITAS IaC")
    .replace(/\bzizmor\b/gi, "CI/CD security audit")
    .replace(/\bactionlint\b/gi, "Workflow linter")
    .replace(/\bkube[-_]linter\b/gi, "Kubernetes security audit")
    .replace(/\btflint\b/gi, "Terraform audit")
    .replace(/\bbandit\b/gi, "Python security audit")
    .replace(/\bnjsscan\b/gi, "Node.js security audit")
    .replace(/\bosv[-_]scanner\b/gi, "Dependency advisory")
    .replace(/\bosv\b(?!-)/gi, "Dependency advisory");
}

export function sanitizeRuleId(ruleId?: string | null): string | null {
  if (!ruleId) return null;
  const cleaned = ruleId
    .trim()
    .replace(/^openrouter\//i, "veritas-ai/")
    .replace(/^semgrep[./:-]?/i, "")
    .replace(/^njsscan$/i, "node-sast");
  return cleaned || null;
}

export function sanitizeProgressLog(log?: string | null): string {
  if (!log) return "";
  return sanitizeFindingText(log);
}
