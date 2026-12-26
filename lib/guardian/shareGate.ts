// Deterministic Share / Google Drive Exposure, AWS S3/IAM Policy, Generic ACL & Billing Cliff Gate ($0 offline engine).

import { canonicalStringify, sha256Hex } from "./sha256.ts";
import { detectSensitiveItems, maskSensitiveEvidence, redactSensitiveText, stripOuidParams } from "./secrets.ts";
import { SCOPE_BOUNDARY_NOTICE, type Finding, type GateDecision, type GuardianReport, type ShareGateInput } from "./types.ts";

const SENSITIVE_NAME_PATTERN =
  /(readme|blueprint|checklist|strategy|master_handoff|_archive|self_test_private|muse-submission-pack|\.env|secret|credential|keystore|roadmap)/i;

const FOLDER_MIME = "application/vnd.google-apps.folder";

interface DrivePerm {
  id?: string;
  type?: string;
  role?: string;
  allowFileDiscovery?: boolean;
}

interface DriveItem {
  id?: string;
  name?: string;
  mimeType?: string;
  permissions?: DrivePerm[];
}

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function parseAllowlist(raw?: string): Set<string> {
  if (!raw) return new Set();
  return new Set(
    raw
      .split(/[\n,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

function extractDriveItems(raw: string): DriveItem[] | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return null;
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    const arr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === "object" && Array.isArray((parsed as { items?: unknown[] }).items)
        ? (parsed as { items: unknown[] }).items
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { files?: unknown[] }).files)
          ? (parsed as { files: unknown[] }).files
          : parsed && typeof parsed === "object"
            ? [parsed]
            : [];
    const items: DriveItem[] = [];
    for (const entry of arr) {
      if (!entry || typeof entry !== "object") continue;
      const obj = entry as Record<string, unknown>;
      if (Array.isArray(obj.permissions) || typeof obj.mimeType === "string") {
        items.push({
          id: typeof obj.id === "string" ? obj.id : "unknown-id",
          name: typeof obj.name === "string" ? obj.name : "unnamed-item",
          mimeType: typeof obj.mimeType === "string" ? obj.mimeType : "",
          permissions: Array.isArray(obj.permissions) ? (obj.permissions as DrivePerm[]) : [],
        });
      }
    }
    return items.length > 0 ? items : null;
  } catch {
    return null;
  }
}

function scanGenericAclAndAwsPolicies(raw: string, allowlist: Set<string>, findings: Finding[]): boolean {
  let recognized = false;
  const s3PubBlockFalse = /"?(?:BlockPublicAcls|IgnorePublicAcls|BlockPublicPolicy|RestrictPublicBuckets|public_access_block)"?\s*[:=]\s*false/i.exec(raw);
  if (s3PubBlockFalse) {
    recognized = true;
    findings.push({
      id: "sh-s3-block-false",
      workflow: "share",
      ruleId: "SHARE_S3_PUBLIC_POLICY",
      severity: "block",
      title: "AWS S3 public access block disabled",
      evidence: s3PubBlockFalse[0],
      explanation: "Disabling S3 Block Public Access allows bucket objects to be exposed publicly.",
      suggestedFix: "Set BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, and RestrictPublicBuckets to true.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  // Try JSON AST inspection for AWS IAM / S3 statements & generic ACL objects
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return recognized;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return recognized;
  }

  let aclSeq = 0;
  const visited = new Set<object>();
  const walk = (node: unknown) => {
    if (!node || typeof node !== "object") return;
    if (visited.has(node)) return;
    visited.add(node);

    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }

    const obj = node as Record<string, unknown>;

    // AWS S3 / IAM Policy Statement checks
    if (
      "Statement" in obj ||
      "BlockPublicAcls" in obj ||
      "IgnorePublicAcls" in obj ||
      "BlockPublicPolicy" in obj ||
      "RestrictPublicBuckets" in obj ||
      "isPublic" in obj ||
      "visibility" in obj ||
      "publicAccess" in obj ||
      "permissions" in obj
    ) {
      recognized = true;
    }
    const effect = typeof obj.Effect === "string" ? obj.Effect : "";
    if (effect) recognized = true;
    if (effect.toLowerCase() === "allow") {
      const principal = obj.Principal;
      const isWildcardPrincipal =
        principal === "*" ||
        (principal &&
          typeof principal === "object" &&
          !Array.isArray(principal) &&
          Object.values(principal as Record<string, unknown>).some((v) => v === "*" || (Array.isArray(v) && v.includes("*"))));

      if (isWildcardPrincipal) {
        aclSeq += 1;
        findings.push({
          id: `sh-s3-pub-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_S3_PUBLIC_POLICY",
          severity: "block",
          title: "AWS policy grants public Allow to Principal '*'",
          evidence: JSON.stringify({ Effect: obj.Effect, Principal: obj.Principal, Action: obj.Action ?? "" }).slice(0, 180),
          explanation: "Allowing Principal '*' opens the S3 bucket or resource to anyone on the internet.",
          suggestedFix: "Restrict Principal to specific IAM role/account ARNs and keep S3 Block Public Access enabled.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      }

      const actions = Array.isArray(obj.Action) ? obj.Action : [obj.Action];
      const resources = Array.isArray(obj.Resource) ? obj.Resource : [obj.Resource];
      const hasStarAction = actions.some((a) => a === "*" || (typeof a === "string" && a.endsWith(":*")));
      const hasStarResource = resources.some((r) => r === "*");
      if (actions.some((a) => a === "*") && hasStarResource) {
        aclSeq += 1;
        findings.push({
          id: `sh-iam-star-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_IAM_WILDCARD_ADMIN",
          severity: "block",
          title: "AWS IAM wildcard admin policy (Action '*' on Resource '*')",
          evidence: JSON.stringify({ Effect: obj.Effect, Action: obj.Action, Resource: obj.Resource }).slice(0, 180),
          explanation: "Granting Action '*' on Resource '*' gives unrestricted access across AWS services and violates least privilege.",
          suggestedFix: "Scope Action to required operations (e.g., bedrock:InvokeModel) and Resource to exact ARNs.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      } else if (hasStarAction && hasStarResource) {
        aclSeq += 1;
        findings.push({
          id: `sh-iam-svcstar-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_IAM_WILDCARD_ADMIN",
          severity: "warn",
          title: "Broad AWS IAM service wildcard on Resource '*'",
          evidence: JSON.stringify({ Effect: obj.Effect, Action: obj.Action, Resource: obj.Resource }).slice(0, 180),
          explanation: "Service-wide wildcard permissions on '*' expand the blast radius if credentials leak.",
          suggestedFix: "Narrow Action and Resource to the minimum required ARNs.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      }
    }

    // Generic non-Drive JSON ACL objects ({ isPublic: true, canEdit: true, fileName: ... })
    const fileLabel =
      typeof obj.fileName === "string"
        ? obj.fileName
        : typeof obj.name === "string"
          ? obj.name
          : typeof obj.path === "string"
            ? obj.path
            : "";
    const isAllowlisted = fileLabel ? allowlist.has(fileLabel.toLowerCase()) : false;
    const isPublic =
      obj.isPublic === true ||
      (typeof obj.visibility === "string" && obj.visibility.toLowerCase() === "public") ||
      (typeof obj.publicAccess === "string" && /write|edit|read_write/i.test(obj.publicAccess));
    const canEdit = obj.canEdit === true || (typeof obj.publicAccess === "string" && /write|edit/i.test(obj.publicAccess));

    if (isPublic && !isAllowlisted && (canEdit || (fileLabel && SENSITIVE_NAME_PATTERN.test(fileLabel)) || obj.visibility === "public")) {
      aclSeq += 1;
      findings.push({
        id: `sh-acl-${aclSeq}`,
        workflow: "share",
        ruleId: "SHARE_GENERIC_PUBLIC_ACL",
        severity: "block",
        title: `Public ACL exposure${fileLabel ? ` on ${fileLabel}` : ""}${canEdit ? " (editable)" : ""}`,
        evidence: JSON.stringify({
          ...(fileLabel ? { file: fileLabel } : {}),
          ...(obj.isPublic !== undefined ? { isPublic: obj.isPublic } : {}),
          ...(obj.canEdit !== undefined ? { canEdit: obj.canEdit } : {}),
          ...(obj.visibility !== undefined ? { visibility: obj.visibility } : {}),
          ...(obj.publicAccess !== undefined ? { publicAccess: obj.publicAccess } : {}),
        }).slice(0, 180),
        explanation: canEdit
          ? "A public item also permits editing/writing by unauthenticated viewers."
          : "This generic ACL entry marks a sensitive or internal resource as publicly accessible.",
        suggestedFix: canEdit
          ? "Disable public write/edit permissions and restrict access to named accounts."
          : "Switch visibility to private, or explicitly add the filename to Allowlisted Public Filenames if intentional.",
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }

    for (const v of Object.values(obj)) walk(v);
  };

  walk(parsed);
  return recognized;
}

export function evaluateShareGate(input: ShareGateInput, nowIso?: string): GuardianReport {
  const findings: Finding[] = [];
  const allowlist = parseAllowlist(input.allowPublicFilenames);
  const uninspectedNotice: string[] = [
    "Does not connect to Google Drive or AWS APIs directly; inspects only the pasted JSON, URLs, or config text.",
  ];
  const normalizedInput: ShareGateInput = {
    rawPayload: input.rawPayload,
    creditExpiryIso: input.creditExpiryIso,
    judgingEndIso: input.judgingEndIso,
    allowPublicFilenames: input.allowPublicFilenames ?? "",
  };
  const checkedAt = nowIso ?? new Date().toISOString();
  const inputSha256 = sha256Hex(canonicalStringify(normalizedInput));

  let fixedText = input.rawPayload;

  // 1. Structured Google Drive permissions / audit JSON checks
  const driveItems = extractDriveItems(input.rawPayload);
  if (driveItems) {
    const cmdFixes: string[] = [];
    driveItems.forEach((item, idx) => {
      const perms = item.permissions ?? [];
      const isAllowlisted = allowlist.has((item.name ?? "").toLowerCase());
      for (const perm of perms) {
        if (perm.type !== "anyone") continue;
        const role = (perm.role ?? "reader").toLowerCase();
        const isFolder = item.mimeType === FOLDER_MIME;
        const isSensitive = SENSITIVE_NAME_PATTERN.test(item.name ?? "");
        const permId = perm.id ?? "anyoneWithLink";

        if (role === "writer" || role === "commenter" || role === "editor") {
          const cmd = `gdrive mutate remove-permission ${item.id} ${permId}`;
          cmdFixes.push(cmd);
          findings.push({
            id: `sh-writer-${idx}`,
            workflow: "share",
            ruleId: "SHARE_PUBLIC_WRITER",
            severity: "block",
            title: `Public ${role} access enabled on ${item.name}`,
            evidence: `${item.name} (${item.id}): type=anyone, role=${role}`,
            explanation: "Anyone with the link can modify or comment on this resource.",
            suggestedFix: `Revoke public access: ${cmd}`,
            autoFixable: true,
            fieldPath: `items[${idx}].permissions`,
          });
        } else if ((isFolder || isSensitive) && !isAllowlisted) {
          const cmd = `gdrive mutate remove-permission ${item.id} ${permId}`;
          cmdFixes.push(cmd);
          findings.push({
            id: `sh-pub-${idx}`,
            workflow: "share",
            ruleId: "SHARE_PUBLIC_SENSITIVE_OR_FOLDER",
            severity: "block",
            title: `Public link exposed on ${isFolder ? "folder" : "sensitive file"}: ${item.name}`,
            evidence: `${item.name} (${item.id}): type=anyone, role=${role}${isFolder ? ", folder" : ""}`,
            explanation: isFolder
              ? "Public access on a folder exposes every inherited file inside it, including unpublished drafts and strategies."
              : "This filename matches an internal, private, or unreleased asset pattern that should stay owner-only.",
            suggestedFix: `Set to owner-only: ${cmd}`,
            autoFixable: true,
            fieldPath: `items[${idx}].permissions`,
          });
        }

        if (perm.allowFileDiscovery === true) {
          findings.push({
            id: `sh-disc-${idx}`,
            workflow: "share",
            ruleId: "SHARE_ALLOW_FILE_DISCOVERY",
            severity: "warn",
            title: `Search indexing enabled on ${item.name}`,
            evidence: `${item.name} (${item.id}): allowFileDiscovery=true`,
            explanation: "This item can appear in search results beyond people who were given the link.",
            suggestedFix: "Disable allowFileDiscovery so link sharing stays unlisted.",
            autoFixable: false,
            fieldPath: `items[${idx}].permissions`,
          });
        }
      }
    });

    if (cmdFixes.length > 0) {
      fixedText = `${fixedText}\n\n# Suggested permission remediation commands (review before running):\n${cmdFixes.join("\n")}`;
    }
  } else {
    uninspectedNotice.push("Input was not recognized as Google Drive permissions JSON; Drive permission-object rules skipped.");
  }

  // 2. AWS S3 public policy, IAM wildcard admin, and generic JSON ACL checks
  const recognizedPolicyOrAcl = scanGenericAclAndAwsPolicies(input.rawPayload, allowlist, findings);

  // 3. ouid query param stripping
  const ouidRes = stripOuidParams(fixedText);
  if (ouidRes.removedCount > 0) {
    const match = input.rawPayload.match(/[?&]ouid=[A-Za-z0-9_-]+/i);
    findings.push({
      id: "sh-ouid",
      workflow: "share",
      ruleId: "SHARE_OUID_PARAM",
      severity: "warn",
      title: "Google account identifier (ouid) present in link",
      evidence: match ? match[0] : "ouid parameter",
      explanation: "Sharing URLs with ouid query parameters exposes an account index unnecessary for read access.",
      suggestedFix: "Remove the ouid query parameter before sharing the URL.",
      autoFixable: true,
      fieldPath: "rawPayload",
    });
    fixedText = ouidRes.cleaned;
  }

  // 4. Secrets / obfuscated tokens / PII / confidential markers in raw payload
  const sens = detectSensitiveItems(input.rawPayload);
  let secretSeq = 0;
  for (const hit of sens) {
    if (hit.kind === "url_param") continue;
    secretSeq += 1;
    findings.push({
      id: `sh-sec-${secretSeq}`,
      workflow: "share",
      ruleId: hit.kind === "strategy" ? "SHARE_CONFIDENTIAL_MARKER" : "SHARE_SECRET_OR_ENV",
      severity: "block",
      title: hit.label,
      evidence: hit.kind === "secret" || hit.kind === "pii" ? maskSensitiveEvidence(hit) : hit.match,
      explanation:
        hit.kind === "strategy"
          ? "Unreleased strategy or confidential marker detected inside content prepared for sharing."
          : "Credential, key, obfuscated token, or personal identifier detected inside content prepared for sharing.",
      suggestedFix:
        hit.kind === "strategy"
          ? "Move this content to an owner-only folder before sharing."
          : "Redact the credential or personal identifier and rotate it if already exposed.",
      autoFixable: hit.kind !== "strategy",
      fieldPath: "rawPayload",
    });
  }

  // Auto-redact secrets in fixedText
  const red = redactSensitiveText(fixedText);
  if (red.count > 0) {
    fixedText = red.redacted;
  }

  // 5. Billing cliff / paid add-on / overage text checks
  const billingPatterns: Array<{ id: string; severity: "block" | "warn"; title: string; regex: RegExp; explanation: string; fix: string }> = [
    {
      id: "sh-bill-overage",
      severity: "block",
      title: "Paid overage billing flag enabled",
      regex: /"?overage"?\s*[:=]\s*true|auto[- ]?upgrade\s*[:=]\s*true/i,
      explanation: "Enabling overage billing can trigger automatic charges beyond the free tier.",
      fix: "Keep overage disabled unless spending is explicitly approved with a hard budget cap.",
    },
    {
      id: "sh-bill-wholemonth",
      severity: "block",
      title: "Whole-month billing cliff detected",
      regex: /whole[- ]month|from the first (?:cent|\$0\.01)|첫\s*1센트|전액\s*청구/i,
      explanation: "Exceeding the free threshold may retroactively bill the entire month rather than only the excess.",
      fix: "Stop workloads before the threshold or confirm whether explicit spend approval is granted.",
    },
    {
      id: "sh-bill-addon",
      severity: "warn",
      title: "Separately billed cloud add-on referenced",
      regex: /Route\s*53\s*Hosted\s*Zone|Amazon\s*Bedrock|bedrock:InvokeModel|\bS3\b.*bucket|HostedZone/i,
      explanation: "This service is billed separately from $0/month hosting tiers (e.g., Amplify Basic).",
      fix: "Confirm whether the add-on is required and approve a cost cap before deployment.",
    },
    {
      id: "sh-bill-autopause",
      severity: "warn",
      title: "Inactivity auto-pause notice detected",
      regex: /7[- ]day.*(?:pause|inactiv)|비활동.*(?:일시정지|정지)/i,
      explanation: "Backend may automatically sleep during a multi-week judging or review window.",
      fix: "Check platform terms for permitted health-check options or plan an active warm-up before judging.",
    },
  ];

  for (const bp of billingPatterns) {
    const m = input.rawPayload.match(bp.regex);
    if (m) {
      findings.push({
        id: bp.id,
        workflow: "share",
        ruleId: "SHARE_BILLING_CLIFF_RISK",
        severity: bp.severity,
        title: bp.title,
        evidence: m[0],
        explanation: bp.explanation,
        suggestedFix: bp.fix,
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }
  }

  // 6. Optional credit expiry vs judging end check (validate timestamps too)
  if (input.creditExpiryIso.trim() && Number.isNaN(Date.parse(input.creditExpiryIso))) {
    findings.push({
      id: "sh-bad-credit-ts",
      workflow: "share",
      ruleId: "SHARE_INVALID_TIMESTAMP",
      severity: "warn",
      title: "Invalid credit expiry timestamp format",
      evidence: `creditExpiryIso="${input.creditExpiryIso}"`,
      explanation: "Could not parse creditExpiryIso, so credit-expiry conflict verification was skipped.",
      suggestedFix: "Use a valid ISO-8601 timestamp (e.g., 2026-12-31T23:59:00Z).",
      autoFixable: false,
      fieldPath: "creditExpiryIso",
    });
  }
  if (input.judgingEndIso.trim() && Number.isNaN(Date.parse(input.judgingEndIso))) {
    findings.push({
      id: "sh-bad-judging-ts",
      workflow: "share",
      ruleId: "SHARE_INVALID_TIMESTAMP",
      severity: "warn",
      title: "Invalid judging end timestamp format",
      evidence: `judgingEndIso="${input.judgingEndIso}"`,
      explanation: "Could not parse judgingEndIso, so credit-expiry conflict verification was skipped.",
      suggestedFix: "Use a valid ISO-8601 timestamp (e.g., 2027-01-07T23:59:00Z).",
      autoFixable: false,
      fieldPath: "judgingEndIso",
    });
  }
  if (input.creditExpiryIso.trim() && input.judgingEndIso.trim()) {
    const exp = Date.parse(input.creditExpiryIso);
    const end = Date.parse(input.judgingEndIso);
    if (!Number.isNaN(exp) && !Number.isNaN(end) && exp < end) {
      findings.push({
        id: "sh-credit-exp",
        workflow: "share",
        ruleId: "SHARE_BILLING_CLIFF_RISK",
        severity: "block",
        title: "Free credit expires before judging/review ends",
        evidence: `creditExpiry=${input.creditExpiryIso} < judgingEnd=${input.judgingEndIso}`,
        explanation: "The live deployment could go offline or incur charges before reviewers finish evaluating it.",
        suggestedFix: "Record a self-contained demo video before expiry and verify hosting continuity or spend approval.",
        autoFixable: false,
        fieldPath: "creditExpiryIso",
      });
    }
  }

  // 7. Unrecognized non-empty payload must not give false CLEAR reassurance
  const isHttpUrl = /https?:\/\/\S+/i.test(input.rawPayload);
  if (input.rawPayload.trim().length > 0 && findings.length === 0 && !driveItems && !recognizedPolicyOrAcl && !isHttpUrl) {
    findings.push({
      id: "sh-unrecognized-format",
      workflow: "share",
      ruleId: "SHARE_UNRECOGNIZED_FORMAT",
      severity: "warn",
      title: "Unrecognized share/permission format — manual review required",
      evidence: `unrecognized payload (${input.rawPayload.trim().length} chars)`,
      explanation: "The input did not match Google Drive permissions JSON, AWS S3/IAM JSON, generic ACL JSON, or a share URL, so permission exposure could not be verified automatically.",
      suggestedFix: "Paste structured Drive permissions JSON ({items:[...]} or {files:[...]}), an AWS policy JSON, or review permissions directly.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  return {
    workflow: "share",
    gateDecision: decisionOf(findings),
    findings,
    redactedOrFixedPayload: fixedText,
    uninspectedNotice,
    checkedAt,
    inputSha256,
    engineMode: "deterministic-offline ($0)",
    scopeNotice: SCOPE_BOUNDARY_NOTICE,
  };
}
