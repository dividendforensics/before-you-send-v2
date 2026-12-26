// Deterministic Share / Google Drive Exposure, AWS S3/IAM/RDS/SG Policy, Generic ACL & Billing Cliff Gate ($0 offline engine).

import { canonicalStringify, sha256Hex } from "./sha256.ts";
import {
  detectSensitiveItems,
  maskSensitiveEvidence,
  redactSensitiveText,
  sanitizeFinding,
  stripOuidParams,
  stripZeroWidth,
} from "./secrets.ts";
import { parseStrictIsoTimestamp } from "./time.ts";
import { SCOPE_BOUNDARY_NOTICE, type Finding, type GateDecision, type GuardianReport, type ShareGateInput } from "./types.ts";

const SENSITIVE_NAME_PATTERN =
  /(?:(?<![A-Za-z])(?:readme|blueprints?|checklists?|strateg(?:y|ies)|master_handoff|_archive|self_test_private|muse-submission-pack|secrets?|credentials?|keystores?|roadmaps?|budgets?|customers?|salar(?:y|ies)|payrolls?|passwords?|contracts?|invoices?|payslips?|tax(?:es)?)(?![A-Za-z])|\.env(?![A-Za-z])|비밀번호|급여|연봉|계약|견적|고객|주민|통장)/i;

const FOLDER_MIME = "application/vnd.google-apps.folder";
const SAFE_CLI_ID_RE = /^[A-Za-z0-9._-]+$/;
const MAX_WALK_DEPTH = 64;
const MAX_WALK_NODES = 10_000;
const SENSITIVE_PORTS = new Set([22, 23, 3389, 3306, 5432, 6379, 9200, 27017, 1433]);
const WRITE_ROLES = new Set(["writer", "commenter", "editor", "organizer", "fileorganizer", "owner"]);
const SHARE_URL_HOST_RE = /^https?:\/\/(?:drive\.google\.com|docs\.google\.com|www\.dropbox\.com|dropbox\.com|notion\.so|www\.notion\.so|[^/\s]*\.s3[^/\s]*\.amazonaws\.com|[^/\s]*\.blob\.core\.windows\.net|storage\.googleapis\.com)/i;

interface DrivePerm {
  id?: string;
  type?: string;
  role?: string;
  allowFileDiscovery?: boolean;
}

interface DriveItem {
  id: string;
  name: string;
  hasExplicitName: boolean;
  mimeType: string;
  permissions: DrivePerm[];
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
      .map((s) => stripZeroWidth(s).trim().toLowerCase())
      .filter(Boolean),
  );
}

function safeCliToken(raw: string | undefined, fallback: string): string {
  if (!raw) return fallback;
  const cleaned = stripZeroWidth(raw).trim();
  return SAFE_CLI_ID_RE.test(cleaned) ? cleaned : "<INVALID_ID_SANITIZED>";
}

/** Shared canonical payload shape for deterministic client/server SHA-256 parity. */
export function normalizeShareInput(input: ShareGateInput): ShareGateInput {
  return {
    rawPayload: input.rawPayload ?? "",
    creditExpiryIso: input.creditExpiryIso ?? "",
    judgingEndIso: input.judgingEndIso ?? "",
    allowPublicFilenames: input.allowPublicFilenames ?? "",
  };
}

function isPureUrlList(raw: string): boolean {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  return lines.length > 0 && lines.every((l) => /^https?:\/\/\S+$/i.test(l));
}

function isWildcardArnResource(r: unknown): boolean {
  if (r === "*") return true;
  if (typeof r !== "string") return false;
  return /^arn:aws:[^:]*:[^:]*:[^:]*:(?:\*|[^/]*\/\*)$/i.test(r) || r === "arn:aws:s3:::*";
}

function hasRestrictiveCondition(cond: unknown): boolean {
  if (!cond || typeof cond !== "object" || Array.isArray(cond)) return false;
  const c = cond as Record<string, unknown>;
  const json = JSON.stringify(c);
  if (/0\.0\.0\.0\/0|::\/0/.test(json)) return false;
  return /(?:aws:SourceArn|aws:SourceVpce|aws:PrincipalOrgID|aws:SourceAccount)/i.test(json);
}

function evaluateDriveItem(item: DriveItem, idx: number, allowlist: Set<string>, findings: Finding[]) {
  const normName = stripZeroWidth(item.name).trim();
  const isAllowlisted = item.hasExplicitName && allowlist.has(normName.toLowerCase());
  const isFolder = item.mimeType.toLowerCase() === FOLDER_MIME;
  const isSensitive = SENSITIVE_NAME_PATTERN.test(normName);
  const safeItemId = safeCliToken(item.id, "unknown-id");
  const safeDisplayName = redactSensitiveText(normName).redacted;

  item.permissions.forEach((perm, pIdx) => {
    const pType = stripZeroWidth(String(perm.type ?? "")).trim().toLowerCase();
    const pId = stripZeroWidth(String(perm.id ?? "")).trim().toLowerCase();
    const role = stripZeroWidth(String(perm.role ?? "reader")).trim().toLowerCase();
    const safePermId = safeCliToken(perm.id, "anyoneWithLink");
    const isAnyone =
      pType === "anyone" ||
      pType === "anyonewithlink" ||
      (!pType && (pId === "anyonewithlink" || pId === "anyone"));
    const effectiveType = pType || (isAnyone ? "anyoneWithLink(by-id)" : "");
    const isDomain = pType === "domain";

    if (!isAnyone && !isDomain) return;

    if (isAnyone && WRITE_ROLES.has(role)) {
      const cmd = `gdrive mutate remove-permission ${safeItemId} ${safePermId}`;
      findings.push({
        id: `sh-writer-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_PUBLIC_WRITER",
        severity: "block",
        title: `Public ${role} access enabled on ${safeDisplayName}`,
        evidence: `${safeDisplayName} (${safeItemId}): type=${effectiveType}, role=${role}`,
        explanation: "Anyone with the link has elevated write/modify/owner permissions on this resource.",
        suggestedFix: `Revoke public access directly in Google Drive or review: ${cmd}`,
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    } else if (isAnyone && (isFolder || isSensitive) && !isAllowlisted) {
      const cmd = `gdrive mutate remove-permission ${safeItemId} ${safePermId}`;
      findings.push({
        id: `sh-pub-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_PUBLIC_SENSITIVE_OR_FOLDER",
        severity: "block",
        title: `Public link exposed on ${isFolder ? "folder" : "sensitive file"}: ${safeDisplayName}`,
        evidence: `${safeDisplayName} (${safeItemId}): type=${effectiveType}, role=${role}${isFolder ? ", folder" : ""}`,
        explanation: isFolder
          ? "Public access on a folder exposes every inherited file inside it, including unpublished drafts and strategies."
          : "This filename matches an internal, private, or unreleased asset pattern that should stay owner-only.",
        suggestedFix: `Set to owner-only directly in Google Drive or review: ${cmd}`,
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    } else if (isAnyone && !item.hasExplicitName) {
      findings.push({
        id: `sh-pub-unnamed-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_PUBLIC_UNNAMED_RESOURCE",
        severity: "warn",
        title: `Public ${role} permission on unnamed Drive resource`,
        evidence: `(${safeItemId}): type=${effectiveType}, role=${role}`,
        explanation: "A Drive permission list exposes this item publicly, but the filename/mimeType was omitted so sensitivity could not be verified.",
        suggestedFix: "Confirm the resource is intentionally public or remove the public permission.",
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    } else if (isAnyone && !isAllowlisted) {
      const cmd = `gdrive mutate remove-permission ${safeItemId} ${safePermId}`;
      findings.push({
        id: `sh-pub-link-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_PUBLIC_LINK_UNALLOWLISTED",
        severity: "warn",
        title: `Public link access enabled on ${safeDisplayName}`,
        evidence: `${safeDisplayName} (${safeItemId}): type=${effectiveType}, role=${role}`,
        explanation: "Anyone with the link can view this file. Confirm it is meant to be public, or add it to Allowlisted Public Filenames.",
        suggestedFix: `Confirm public access is intentional, add ${safeDisplayName} to Allowlisted Public Filenames, or revoke public access: ${cmd}`,
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    } else if (isDomain && (WRITE_ROLES.has(role) || isSensitive || isFolder)) {
      findings.push({
        id: `sh-dom-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_DOMAIN_WIDE_ACCESS",
        severity: "warn",
        title: `Domain-wide ${role} access on ${safeDisplayName}`,
        evidence: `${safeDisplayName} (${safeItemId}): type=domain, role=${role}`,
        explanation: "Anyone inside the organization domain can access or edit this resource.",
        suggestedFix: "Confirm whether domain-wide sharing is intended or restrict to named collaborators.",
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    }

    if (perm.allowFileDiscovery === true) {
      findings.push({
        id: `sh-disc-${idx}-${pIdx}`,
        workflow: "share",
        ruleId: "SHARE_ALLOW_FILE_DISCOVERY",
        severity: "warn",
        title: `Search indexing enabled on ${safeDisplayName}`,
        evidence: `${safeDisplayName} (${safeItemId}): allowFileDiscovery=true`,
        explanation: "This item can appear in search results beyond people who were given the link.",
        suggestedFix: "Disable allowFileDiscovery so link sharing stays unlisted.",
        autoFixable: false,
        fieldPath: `items[${idx}].permissions[${pIdx}]`,
      });
    }
  });
}

function scanCloudAndAcl(
  raw: string,
  allowlist: Set<string>,
  findings: Finding[],
): { recognized: boolean; driveCount: number; limitExceeded: boolean } {
  let recognized = false;
  let driveCount = 0;
  let limitExceeded = false;

  // Text-level checks covering JSON, Terraform HCL, YAML, and shell config snippets
  const s3PubBlockFalse =
    /"?(?:Block_?Public_?Acls|Ignore_?Public_?Acls|Block_?Public_?Policy|Restrict_?Public_?Buckets|public_access_block)"?\s*[:=]\s*["']?false["']?\b/i.exec(raw);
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
      suggestedFix: "Set block_public_acls / BlockPublicAcls and related flags to true.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  const cannedAclMatch =
    /(?:["']?(?:acl|x-amz-acl|AccessControl)["']?\s*[:=]\s*["']?(public-read-write|public-read|authenticated-read)["']?)/i.exec(raw);
  if (cannedAclMatch) {
    recognized = true;
    findings.push({
      id: "sh-s3-canned-acl",
      workflow: "share",
      ruleId: "SHARE_S3_PUBLIC_POLICY",
      severity: "block",
      title: `Public S3/cloud canned ACL detected (${cannedAclMatch[1]})`,
      evidence: cannedAclMatch[0],
      explanation: "A public canned ACL grants broad read or write access to objects or buckets.",
      suggestedFix: "Use private ACL and explicit IAM policies instead.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  const allUsersMatch = /http:\/\/acs\.amazonaws\.com\/groups\/global\/(AllUsers|AuthenticatedUsers)|\b(allUsers|allAuthenticatedUsers)\b/i.exec(raw);
  if (allUsersMatch) {
    recognized = true;
    findings.push({
      id: "sh-acl-allusers",
      workflow: "share",
      ruleId: "SHARE_S3_PUBLIC_POLICY",
      severity: "block",
      title: `Public cloud ACL group grant (${allUsersMatch[1] || allUsersMatch[2]})`,
      evidence: allUsersMatch[0],
      explanation: "Granting bucket or object permissions to AllUsers/AuthenticatedUsers exposes data broadly on the internet.",
      suggestedFix: "Remove the AllUsers/AuthenticatedUsers grant and restrict access to named principals.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  const rdsPublicMatch = /"?publicly_?[Aa]ccessible"?\s*[:=]\s*["']?true["']?\b/i.exec(raw);
  if (rdsPublicMatch) {
    recognized = true;
    findings.push({
      id: "sh-rds-public",
      workflow: "share",
      ruleId: "SHARE_CLOUD_PUBLIC_EXPOSURE",
      severity: "block",
      title: "Database / resource marked publiclyAccessible=true",
      evidence: rdsPublicMatch[0],
      explanation: "Exposing a database or internal resource directly to the public internet sharply expands the attack surface.",
      suggestedFix: "Set publiclyAccessible to false and place the resource in a private subnet.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  // Iterative JSON AST inspection (explicit stack — zero stack overflow risk!)
  const trimmed = raw.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    return { recognized, driveCount, limitExceeded };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { recognized, driveCount, limitExceeded };
  }

  const stack: Array<{ node: unknown; depth: number }> = [{ node: parsed, depth: 0 }];
  const visited = new Set<object>();
  let visitedNodes = 0;
  let aclSeq = 0;

  while (stack.length > 0) {
    const cur = stack.pop()!;
    const { node, depth } = cur;
    if (depth > MAX_WALK_DEPTH) {
      limitExceeded = true;
      continue;
    }
    if (!node || typeof node !== "object") continue;
    if (visited.has(node)) continue;
    visitedNodes += 1;
    if (visitedNodes > MAX_WALK_NODES) {
      limitExceeded = true;
      break;
    }
    visited.add(node);

    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i -= 1) {
        if (node[i] && typeof node[i] === "object") {
          stack.push({ node: node[i], depth: depth + 1 });
        }
      }
      continue;
    }

    const obj = node as Record<string, unknown>;

    // Recursively parse double-encoded AWS Policy JSON strings (e.g., aws s3api get-bucket-policy)
    for (const pk of ["Policy", "PolicyDocument", "AssumeRolePolicyDocument"]) {
      const pv = obj[pk];
      if (typeof pv === "string" && pv.length <= 32768 && (pv.trim().startsWith("{") || pv.trim().startsWith("["))) {
        try {
          const inner = JSON.parse(pv);
          if (inner && typeof inner === "object") {
            recognized = true;
            stack.push({ node: inner, depth: depth + 1 });
          }
        } catch {
          // ignore malformed inner policy
        }
      }
    }

    // Google Drive item / permissionList discovery (including nested audit.files[])
    const hasPermsArr = Array.isArray(obj.permissions);
    const hasDriveKind = typeof obj.kind === "string" && /^drive#/i.test(obj.kind);
    if (hasPermsArr || (hasDriveKind && hasPermsArr)) {
      recognized = true;
      const hasExplicitName = typeof obj.name === "string" && obj.name.trim().length > 0;
      const dItem: DriveItem = {
        id: typeof obj.id === "string" ? obj.id : "unknown-id",
        name: hasExplicitName ? (obj.name as string) : "unnamed-item",
        hasExplicitName,
        mimeType: typeof obj.mimeType === "string" ? obj.mimeType : "",
        permissions: (obj.permissions as DrivePerm[]).filter((p) => p && typeof p === "object"),
      };
      evaluateDriveItem(dItem, driveCount, allowlist, findings);
      driveCount += 1;
    } else if (typeof obj.mimeType === "string" && typeof obj.name === "string") {
      recognized = true;
      driveCount += 1;
    }

    // Policy/ACL key presence flags
    if (
      "Statement" in obj ||
      "BlockPublicAcls" in obj ||
      "IgnorePublicAcls" in obj ||
      "BlockPublicPolicy" in obj ||
      "RestrictPublicBuckets" in obj ||
      "Grants" in obj ||
      "isPublic" in obj ||
      "visibility" in obj ||
      "publicAccess" in obj ||
      "CidrIp" in obj ||
      "CidrIpv6" in obj ||
      "cidr_blocks" in obj
    ) {
      recognized = true;
    }

    // Security Group / Firewall open-internet ingress checks (0.0.0.0/0, ::/0)
    const cidr =
      typeof obj.CidrIp === "string"
        ? obj.CidrIp
        : typeof obj.CidrIpv6 === "string"
          ? obj.CidrIpv6
          : "";
    if (cidr === "0.0.0.0/0" || cidr === "::/0") {
      const fromPort = typeof obj.FromPort === "number" ? obj.FromPort : undefined;
      const toPort = typeof obj.ToPort === "number" ? obj.ToPort : fromPort;
      const sensitive =
        fromPort === undefined ||
        fromPort === -1 ||
        [...SENSITIVE_PORTS].some((p) => fromPort <= p && (toPort ?? fromPort) >= p);
      aclSeq += 1;
      findings.push({
        id: `sh-sg-open-${aclSeq}`,
        workflow: "share",
        ruleId: "SHARE_CLOUD_PUBLIC_EXPOSURE",
        severity: sensitive ? "block" : "warn",
        title: `Open internet ingress (${cidr})${fromPort !== undefined ? ` port ${fromPort}${toPort && toPort !== fromPort ? `-${toPort}` : ""}` : ""}`,
        evidence: `cidr=${cidr}${fromPort !== undefined ? ` port=${fromPort}` : ""}`,
        explanation: "Allowing ingress from all IPv4/IPv6 addresses exposes services (especially SSH/RDP/DB ports) to internet scanners.",
        suggestedFix: "Restrict CIDR to specific office/VPN IPs or use a private bastion/SSM Session Manager.",
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }

    // AWS S3 / IAM Policy Statement checks
    const effect = typeof obj.Effect === "string" ? obj.Effect : "";
    if (effect) recognized = true;
    if (effect.toLowerCase() === "allow") {
      const hasNotPrincipal = "NotPrincipal" in obj;
      const hasNotAction = "NotAction" in obj;
      const hasNotResource = "NotResource" in obj;
      const principal = obj.Principal;
      const isWildcardPrincipal =
        principal === "*" ||
        (Array.isArray(principal) && principal.includes("*")) ||
        (principal &&
          typeof principal === "object" &&
          !Array.isArray(principal) &&
          Object.values(principal as Record<string, unknown>).some(
            (v) =>
              v === "*" ||
              (typeof v === "string" && /^arn:aws:iam::\*:root$/i.test(v)) ||
              (Array.isArray(v) && v.includes("*")),
          ));

      if (hasNotPrincipal) {
        aclSeq += 1;
        findings.push({
          id: `sh-notprincipal-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_S3_PUBLIC_POLICY",
          severity: "block",
          title: "AWS Allow policy uses NotPrincipal (grants access to everyone else)",
          evidence: JSON.stringify({ Effect: obj.Effect, NotPrincipal: "(present)" }).slice(0, 120),
          explanation: "Combining Allow with NotPrincipal effectively grants access to all anonymous/external principals except the excluded one.",
          suggestedFix: "Replace NotPrincipal with an explicit Principal allowlist.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      } else if (isWildcardPrincipal) {
        const restricted = hasRestrictiveCondition(obj.Condition);
        aclSeq += 1;
        findings.push({
          id: `sh-s3-pub-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_S3_PUBLIC_POLICY",
          severity: restricted ? "warn" : "block",
          title: restricted
            ? "AWS policy grants Allow to Principal '*' with Condition (verify scope)"
            : "AWS policy grants public Allow to Principal '*'",
          evidence: `Effect=Allow, Principal=*, restrictedCondition=${restricted}`,
          explanation: "Allowing Principal '*' opens the S3 bucket or resource to anyone unless tightly constrained by Condition.",
          suggestedFix: "Restrict Principal to specific IAM role/account ARNs and keep S3 Block Public Access enabled.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      }

      const actions = Array.isArray(obj.Action) ? obj.Action : [obj.Action];
      const resources = Array.isArray(obj.Resource) ? obj.Resource : [obj.Resource];
      const hasStarAction = actions.some((a) => a === "*" || (typeof a === "string" && a.endsWith(":*")));
      const hasStarResource = resources.some((r) => isWildcardArnResource(r)) || hasNotResource;

      if (hasNotAction) {
        aclSeq += 1;
        findings.push({
          id: `sh-notaction-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_IAM_WILDCARD_ADMIN",
          severity: "block",
          title: "AWS Allow policy uses NotAction (broad implicit privileges)",
          evidence: `Effect=Allow, NotAction=(present)`,
          explanation: "Allow + NotAction grants every action except the excluded list, bypassing least-privilege intent.",
          suggestedFix: "Replace NotAction with explicit required Action names.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      } else if (actions.some((a) => a === "*") && hasStarResource) {
        aclSeq += 1;
        findings.push({
          id: `sh-iam-star-${aclSeq}`,
          workflow: "share",
          ruleId: "SHARE_IAM_WILDCARD_ADMIN",
          severity: "block",
          title: "AWS IAM wildcard admin policy (Action '*' on broad Resource)",
          evidence: `Effect=Allow, Action=*, wildcardResource=true`,
          explanation: "Granting Action '*' on wildcard resources gives unrestricted access across AWS services and violates least privilege.",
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
          title: "Broad AWS IAM service wildcard on wildcard Resource",
          evidence: `Effect=Allow, serviceWildcard=true, wildcardResource=true`,
          explanation: "Service-wide wildcard permissions expand the blast radius if credentials leak.",
          suggestedFix: "Narrow Action and Resource to the minimum required ARNs.",
          autoFixable: false,
          fieldPath: "rawPayload",
        });
      }
    }

    // Generic non-Drive JSON ACL objects ({ isPublic: true, canEdit: true, visibility: "PUBLIC", publicAccess: true })
    const rawFileLabel =
      typeof obj.fileName === "string"
        ? obj.fileName
        : typeof obj.name === "string"
          ? obj.name
          : typeof obj.path === "string"
            ? obj.path
            : "";
    const fileLabel = redactSensitiveText(stripZeroWidth(rawFileLabel)).redacted;
    const isAllowlisted = rawFileLabel ? allowlist.has(stripZeroWidth(rawFileLabel).trim().toLowerCase()) : false;
    const isVisPublic = typeof obj.visibility === "string" && obj.visibility.trim().toLowerCase() === "public";
    const isPubAccess =
      obj.publicAccess === true ||
      (typeof obj.publicAccess === "string" &&
        /^(?:read|public|all|full|write|edit|read_write|blob|container|anonymous|enabled)$/i.test(obj.publicAccess.trim()));
    const isPublic = obj.isPublic === true || isVisPublic || isPubAccess;
    const canEdit =
      obj.canEdit === true ||
      (typeof obj.publicAccess === "string" && /write|edit/i.test(obj.publicAccess));

    // Public write/edit is ALWAYS blocked even if filename is allowlisted.
    if (isPublic && (canEdit || !isAllowlisted)) {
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
          ? "A public item also permits editing/writing by unauthenticated viewers (allowlist cannot bypass public write)."
          : "This generic ACL entry marks a resource as publicly accessible.",
        suggestedFix: canEdit
          ? "Disable public write/edit permissions and restrict access to named accounts."
          : "Switch visibility to private, or explicitly add the filename to Allowlisted Public Filenames if intentional.",
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }

    for (const v of Object.values(obj)) {
      if (v && typeof v === "object") {
        stack.push({ node: v, depth: depth + 1 });
      }
    }
  }

  return { recognized, driveCount, limitExceeded };
}

export function evaluateShareGate(rawInput: ShareGateInput, nowIso?: string): GuardianReport {
  const input = normalizeShareInput(rawInput);
  const findings: Finding[] = [];
  const allowlist = parseAllowlist(input.allowPublicFilenames);
  const uninspectedNotice: string[] = [
    "Does not connect to Google Drive or AWS APIs directly; inspects only the pasted JSON, URLs, or config text.",
  ];
  const checkedAt = nowIso ?? new Date().toISOString();
  const inputSha256 = sha256Hex(canonicalStringify(input));

  // 0. Empty-form guard
  if (!input.rawPayload.trim()) {
    findings.push({
      id: "sh-empty",
      workflow: "share",
      ruleId: "SHARE_EMPTY_INPUT",
      severity: "warn",
      title: "Empty share/permission input — nothing to inspect",
      evidence: "rawPayload is empty",
      explanation: "Running a check on an empty payload cannot confirm whether any file or bucket is private.",
      suggestedFix: "Paste Google Drive permissions JSON, an AWS S3/IAM policy JSON, or click Load realistic incident example.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
    return {
      workflow: "share",
      gateDecision: decisionOf(findings),
      findings: findings.map(sanitizeFinding),
      redactedOrFixedPayload: "",
      uninspectedNotice,
      checkedAt,
      inputSha256,
      engineMode: "deterministic-offline ($0)",
      scopeNotice: SCOPE_BOUNDARY_NOTICE,
    };
  }

  let fixedText = input.rawPayload;

  // 1. Google Drive (including nested audit.files[] & drive#permissionList), AWS S3/IAM/RDS/SG & Generic ACL checks
  const scan = scanCloudAndAcl(input.rawPayload, allowlist, findings);
  if (scan.driveCount === 0) {
    uninspectedNotice.push("Input was not recognized as Google Drive permissions JSON; Drive permission-object rules skipped.");
  }
  if (scan.limitExceeded) {
    findings.push({
      id: "sh-json-limit",
      workflow: "share",
      ruleId: "SHARE_UNRECOGNIZED_FORMAT",
      severity: "warn",
      title: "JSON nesting/node inspection limit reached — manual review required",
      evidence: `maxDepth=${MAX_WALK_DEPTH}, maxNodes=${MAX_WALK_NODES}`,
      explanation: "Extremely deep or large JSON structures are truncated to prevent DoS crashes.",
      suggestedFix: "Paste a smaller excerpt covering the target resource permissions.",
      autoFixable: false,
      fieldPath: "rawPayload",
    });
  }

  // 2. ouid query param stripping
  const ouidRes = stripOuidParams(fixedText);
  if (ouidRes.removedCount > 0) {
    findings.push({
      id: "sh-ouid",
      workflow: "share",
      ruleId: "SHARE_OUID_PARAM",
      severity: "warn",
      title: "Google account identifier (ouid) present in link",
      evidence: `removedCount=${ouidRes.removedCount} ouid parameter(s)`,
      explanation: "Sharing URLs with ouid query parameters exposes an account index unnecessary for read access.",
      suggestedFix: "Remove the ouid query parameter before sharing the URL.",
      autoFixable: true,
      fieldPath: "rawPayload",
    });
    fixedText = ouidRes.cleaned;
  }

  // 3. Secrets / obfuscated tokens / PII / confidential markers in rawPayload AND allowPublicFilenames
  const combinedText = `${input.rawPayload}\n${input.allowPublicFilenames ?? ""}`;
  const sens = detectSensitiveItems(combinedText);
  let secretSeq = 0;
  for (const hit of sens) {
    if (hit.kind === "url_param") continue;
    secretSeq += 1;
    findings.push({
      id: `sh-sec-${secretSeq}`,
      workflow: "share",
      ruleId: hit.kind === "strategy" ? "SHARE_CONFIDENTIAL_MARKER" : "SHARE_SECRET_OR_ENV",
      severity: hit.severity ?? "block",
      title: hit.label,
      evidence: hit.kind === "secret" || hit.kind === "pii" ? maskSensitiveEvidence(hit) : hit.match,
      explanation:
        hit.kind === "strategy"
          ? "Unreleased strategy or confidential marker detected inside content prepared for sharing."
          : "Common credential, key, obfuscated token, or personal identifier format detected inside content prepared for sharing.",
      suggestedFix:
        hit.kind === "strategy"
          ? "Move this content to an owner-only folder before sharing."
          : "Redact the credential or personal identifier and rotate it if already exposed.",
      autoFixable: hit.kind !== "strategy",
      fieldPath: "rawPayload",
    });
  }

  // Auto-redact secrets in fixedText (never append shell comments onto JSON so Copy Safe Payload remains valid JSON!)
  const red = redactSensitiveText(fixedText);
  if (red.count > 0) {
    fixedText = red.redacted;
  }

  // 4. Billing cliff / paid add-on / overage text checks (bounded linear regexes — zero ReDoS)
  const billingPatterns: Array<{ id: string; severity: "block" | "warn"; title: string; regex: RegExp; explanation: string; fix: string; staticEv: string }> = [
    {
      id: "sh-bill-overage",
      severity: "block",
      title: "Paid overage billing flag enabled",
      regex: /["']?(?:overage|auto[-_ ]?upgrade|autoUpgrade)["']?\s*[:=]\s*["']?true["']?\b/i,
      explanation: "Enabling overage billing can trigger automatic charges beyond the free tier.",
      fix: "Keep overage disabled unless spending is explicitly approved with a hard budget cap.",
      staticEv: "overage/auto-upgrade flag set to true",
    },
    {
      id: "sh-bill-wholemonth",
      severity: "block",
      title: "Whole-month billing cliff detected",
      regex: /whole[- ]month|from the first (?:cent|\$0\.01)|첫\s*1센트|전액\s*청구/i,
      explanation: "Exceeding the free threshold may retroactively bill the entire month rather than only the excess.",
      fix: "Stop workloads before the threshold or confirm whether explicit spend approval is granted.",
      staticEv: "whole-month / first-cent billing cliff notice",
    },
    {
      id: "sh-bill-addon",
      severity: "warn",
      title: "Separately billed cloud add-on referenced",
      regex: /Route\s*53\s*Hosted\s*Zone|Amazon\s*Bedrock|bedrock:InvokeModel|\bS3\b[^\r\n]{0,40}\bbucket\b|HostedZone/i,
      explanation: "This service is billed separately from $0/month hosting tiers (e.g., Amplify Basic).",
      fix: "Confirm whether the add-on is required and approve a cost cap before deployment.",
      staticEv: "separately billed add-on referenced",
    },
    {
      id: "sh-bill-autopause",
      severity: "warn",
      title: "Inactivity auto-pause notice detected",
      regex: /7[- ]day[^\r\n]{0,40}(?:pause|inactiv)|비활동[^\r\n]{0,20}(?:일시정지|정지)/i,
      explanation: "Backend may automatically sleep during a multi-week judging or review window.",
      fix: "Check platform terms for permitted health-check options or plan an active warm-up before judging.",
      staticEv: "7-day inactivity auto-pause notice",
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
        evidence: bp.id === "sh-bill-addon" ? bp.staticEv : redactSensitiveText(m[0]).redacted.slice(0, 120),
        explanation: bp.explanation,
        suggestedFix: bp.fix,
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }
  }

  // 5. Strict credit expiry vs judging end check (rejects 2026-02-30 rollover & missing timezone)
  const expParsed = parseStrictIsoTimestamp(input.creditExpiryIso);
  const endParsed = parseStrictIsoTimestamp(input.judgingEndIso);

  if (input.creditExpiryIso.trim() && !expParsed.ok) {
    findings.push({
      id: "sh-bad-credit-ts",
      workflow: "share",
      ruleId: "SHARE_INVALID_TIMESTAMP",
      severity: "warn",
      title: `Invalid credit expiry timestamp (${expParsed.reason})`,
      evidence: `creditExpiryIso="${input.creditExpiryIso}"`,
      explanation: "Could not strictly parse creditExpiryIso with calendar & timezone validation.",
      suggestedFix: "Use a valid ISO-8601 timestamp with explicit timezone (e.g., 2026-12-31T23:59:00Z).",
      autoFixable: false,
      fieldPath: "creditExpiryIso",
    });
  }
  if (input.judgingEndIso.trim() && !endParsed.ok) {
    findings.push({
      id: "sh-bad-judging-ts",
      workflow: "share",
      ruleId: "SHARE_INVALID_TIMESTAMP",
      severity: "warn",
      title: `Invalid judging end timestamp (${endParsed.reason})`,
      evidence: `judgingEndIso="${input.judgingEndIso}"`,
      explanation: "Could not strictly parse judgingEndIso with calendar & timezone validation.",
      suggestedFix: "Use a valid ISO-8601 timestamp with explicit timezone (e.g., 2027-01-07T23:59:00Z).",
      autoFixable: false,
      fieldPath: "judgingEndIso",
    });
  }
  if (expParsed.ok && endParsed.ok && expParsed.ms < endParsed.ms) {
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

  // 6. Bare cloud/Drive share URLs or unrecognized payloads must NEVER return green CLEAR
  if (findings.length === 0 && !scan.recognized) {
    const pureUrls = isPureUrlList(input.rawPayload);
    const hasShareUrl = pureUrls && input.rawPayload.split(/\r?\n/).some((l) => SHARE_URL_HOST_RE.test(l.trim()));
    if (hasShareUrl) {
      findings.push({
        id: "sh-url-acl-unverified",
        workflow: "share",
        ruleId: "SHARE_URL_ACL_UNVERIFIED",
        severity: "warn",
        title: "Share URL permissions cannot be verified offline",
        evidence: `url-only input (${input.rawPayload.trim().length} chars)`,
        explanation: "Pasting a Drive/cloud share link alone does not reveal whether it is set to Anyone with the link, writer, or private.",
        suggestedFix: "Paste the exported Drive permissions JSON ({items:[...]} or {files:[...]}) or verify sharing settings directly in the web UI.",
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    } else {
      findings.push({
        id: "sh-unrecognized-format",
        workflow: "share",
        ruleId: "SHARE_UNRECOGNIZED_FORMAT",
        severity: "warn",
        title: "Unrecognized share/permission format — manual review required",
        evidence: `unrecognized payload (${input.rawPayload.trim().length} chars)`,
        explanation: "The input did not match Google Drive permissions JSON, AWS S3/IAM/RDS/SG JSON, or generic ACL JSON, so exposure could not be verified automatically.",
        suggestedFix: "Paste structured Drive permissions JSON ({items:[...]} or {files:[...]}), an AWS policy JSON, or review permissions directly.",
        autoFixable: false,
        fieldPath: "rawPayload",
      });
    }
  }

  return {
    workflow: "share",
    gateDecision: decisionOf(findings),
    findings: findings.map(sanitizeFinding),
    redactedOrFixedPayload: fixedText,
    uninspectedNotice,
    checkedAt,
    inputSha256,
    engineMode: "deterministic-offline ($0)",
    scopeNotice: SCOPE_BOUNDARY_NOTICE,
  };
}
