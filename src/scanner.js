import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { parseTarEntries } from "./tar.js";
import { parseZipEntries } from "./zip.js";

const MAX_TEXT_SCAN_BYTES = 4 * 1024 * 1024; // 4 MB cap for token/key body scans
const MAX_SOURCEMAP_PARSE_BYTES = 128 * 1024 * 1024; // 128 MB cap so huge .map files like 60MB still inspect

const ALLOWLIST_DOTFILES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.dist",
  ".env.schema",
]);

const SECRET_FILENAME_RULES = [
  { id: "env_file", re: /(?:^|\/)\.env(?:\.[^/]+)?$/i, label: "Environment file with potential secrets" },
  { id: "npmrc", re: /(?:^|\/)\.npmrc$/i, label: "npm config file (may contain auth tokens)" },
  { id: "pypirc", re: /(?:^|\/)\.pypirc$/i, label: "PyPI config file (may contain auth tokens)" },
  { id: "netrc", re: /(?:^|\/)\.netrc$/i, label: ".netrc credentials file" },
  { id: "htpasswd", re: /(?:^|\/)\.htpasswd$/i, label: "htpasswd credentials file" },
  { id: "pgpass", re: /(?:^|\/)\.pgpass$/i, label: "PostgreSQL password file" },
  { id: "my_cnf", re: /(?:^|\/)\.my\.cnf$/i, label: "MySQL config file" },
  { id: "aws_creds", re: /(?:^|\/)\.aws\/credentials$/i, label: "AWS credentials file" },
  { id: "docker_config", re: /(?:^|\/)\.docker\/config\.json$/i, label: "Docker auth config file" },
  { id: "tfstate", re: /(?:^|\/)terraform\.tfstate(?:\.backup)?$/i, label: "Terraform state file" },
  { id: "kubeconfig", re: /(?:^|\/)kubeconfig$/i, label: "Kubernetes kubeconfig file" },
  { id: "ssh_private_key", re: /(?:^|\/)(?:id_rsa|id_ed25519|id_ecdsa|id_dsa)$/i, label: "SSH private key filename" },
  { id: "key_archive", re: /\.(?:p12|pfx|jks|keystore)$/i, label: "Certificate/key archive" },
  { id: "service_account", re: /(?:^|\/)service[-_]account.*\.json$/i, label: "Cloud service-account JSON filename" },
];

const VCS_BLOCK_RE = /(?:^|\/)(?:\.git|\.svn|\.hg)(?:\/|$)/;
const DS_STORE_RE = /(?:^|\/)\.DS_Store$/;
const DB_DUMP_BLOCK_RE = /\.(?:sqlite|sqlite3|db|dump|sql\.gz)$/i;
const DB_SQL_RE = /\.sql$/i;
const KEY_EXT_RE = /\.(?:pem|key)$/i;

const PRIVATE_KEY_HEADER_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----/;

const TOKEN_PATTERNS = [
  {
    id: "aws_access_key",
    provider: "AWS access key",
    re: /\b(AKIA[0-9A-Z]{16})\b/g,
    ignore: (m) => m === "AKIAIOSFODNN7EXAMPLE",
  },
  {
    id: "github_pat",
    provider: "GitHub token",
    re: /\b(ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,})\b/g,
    ignore: () => false,
  },
  {
    id: "slack_token",
    provider: "Slack token",
    re: /\b(xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{16,})\b/g,
    ignore: () => false,
  },
  {
    id: "stripe_live_secret",
    provider: "Stripe live secret key",
    re: /\b(sk_live_[0-9A-Za-z]{24,})\b/g,
    ignore: () => false,
  },
  {
    id: "anthropic_api_key",
    provider: "Anthropic API key",
    re: /\b(sk-ant-api03-[A-Za-z0-9_-]{40,})\b/g,
    ignore: () => false,
  },
  {
    id: "openai_project_key",
    provider: "OpenAI API key",
    re: /\b(sk-proj-[A-Za-z0-9_-]{40,})\b/g,
    ignore: () => false,
  },
  {
    id: "google_api_key",
    provider: "Google API key",
    re: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    ignore: (m) => /EXAMPLE|XXXX|000000/i.test(m),
  },
  {
    id: "sendgrid_api_key",
    provider: "SendGrid API key",
    re: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    ignore: () => false,
  },
];

const TEXT_EXT_RE = /\.(?:js|mjs|cjs|ts|tsx|jsx|json|yaml|yml|toml|ini|cfg|conf|env|txt|md|mdx|rst|html|htm|css|xml|py|sh|rb|go|rs|java|php|sql|pem|key)$/i;
const DOC_EXT_RE = /\.(?:md|mdx|rst)$/i;

export function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function redactToken(secret) {
  const hash = crypto.createHash("sha256").update(secret).digest("hex").slice(0, 8);
  return `len=${secret.length}, sha256=${hash}`;
}

function isProbablyText(buf) {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return false;
  }
  return true;
}

function globToRegex(glob) {
  const normalized = glob.trim().replace(/^\.?\//, "");
  let rx = "^";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i];
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        rx += ".*";
        i++;
        if (normalized[i + 1] === "/") i++;
      } else {
        rx += "[^/]*";
      }
    } else if (ch === "?") {
      rx += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      rx += `\\${ch}`;
    } else {
      rx += ch;
    }
  }
  rx += "$";
  return new RegExp(rx);
}

export function compileIgnorePatterns(patterns) {
  return patterns
    .map((p) => p.trim())
    .filter((p) => p && !p.startsWith("#"))
    .map((p) => ({ raw: p, re: globToRegex(p) }));
}

export function loadIgnoreFile(dir = process.cwd()) {
  const ignorePath = path.join(dir, ".tarstopignore");
  if (!fs.existsSync(ignorePath)) return [];
  return fs.readFileSync(ignorePath, "utf8").split(/\r?\n/);
}

function isIgnored(entryPath, compiledIgnores) {
  if (!compiledIgnores.length) return false;
  const stripped = entryPath.replace(/^package\//, "");
  for (const item of compiledIgnores) {
    if (item.re.test(entryPath) || item.re.test(stripped)) return true;
  }
  return false;
}

function walkDirectory(rootDir) {
  const entries = [];
  function visit(current) {
    const dirents = fs.readdirSync(current, { withFileTypes: true });
    for (const d of dirents) {
      const fullPath = path.join(current, d.name);
      const rel = path.relative(rootDir, fullPath).split(path.sep).join("/");
      if (d.isDirectory()) {
        // Record VCS directory immediately without recursing deep into huge .git/objects
        if (d.name === ".git" || d.name === ".svn" || d.name === ".hg") {
          entries.push({ name: `${rel}/`, size: 0, isDir: true, getBuffer: () => Buffer.alloc(0) });
          continue;
        }
        visit(fullPath);
      } else if (d.isFile()) {
        const stat = fs.statSync(fullPath);
        entries.push({
          name: rel,
          size: stat.size,
          isDir: false,
          getBuffer: () => fs.readFileSync(fullPath),
        });
      }
    }
  }
  visit(rootDir);
  return entries;
}

function inspectSourceMap(entry, buf) {
  let hasSourcesContent = false;
  let embeddedCount = 0;
  let sampleSources = [];

  try {
    const parsed = JSON.parse(buf.toString("utf8"));
    if (Array.isArray(parsed.sourcesContent) && parsed.sourcesContent.some((s) => typeof s === "string" && s.length > 0)) {
      hasSourcesContent = true;
      embeddedCount = parsed.sourcesContent.filter((s) => typeof s === "string" && s.length > 0).length;
    }
    if (Array.isArray(parsed.sources)) {
      sampleSources = parsed.sources
        .filter((s) => typeof s === "string" && s.length > 0)
        .slice(0, 3)
        .map((s) => s.replace(/^(?:\.\.\/)+/, "").slice(0, 60));
    }
  } catch {
    // Fallback string check if JSON is malformed or truncated
    const head = buf.subarray(0, Math.min(buf.length, 65536)).toString("utf8");
    if (head.includes('"sourcesContent"')) {
      hasSourcesContent = true;
    }
  }

  if (hasSourcesContent) {
    const extra = embeddedCount > 0 ? `${embeddedCount} embedded source file${embeddedCount === 1 ? "" : "s"}` : "sourcesContent present";
    const sample = sampleSources.length ? ` (e.g. ${sampleSources.join(", ")})` : "";
    return {
      severity: "block",
      rule: "sourcemap_with_sources",
      entry: entry.name,
      bytes: entry.size,
      message: `Source map leaks original source code (${extra}, ${formatBytes(entry.size)})${sample}`,
      fix: "Strip sourcesContent or exclude *.map from published artifacts (package.json files[] / build config).",
    };
  }

  return {
    severity: "warn",
    rule: "sourcemap_exposed",
    entry: entry.name,
    bytes: entry.size,
    message: `Source map ships without sourcesContent (${formatBytes(entry.size)}), exposing file paths and symbols`,
    fix: "Exclude *.map from release files unless you intend public stack-trace mapping.",
  };
}

function scanEntries(targetLabel, targetType, entries, options = {}) {
  const start = performance.now();
  const compiledIgnores = compileIgnorePatterns(options.ignore || []);
  const strict = Boolean(options.strict);
  const maxBytes = typeof options.maxBytes === "number" ? options.maxBytes : null;

  const findings = [];
  let totalBytes = 0;
  let fileCount = 0;

  for (const entry of entries) {
    if (isIgnored(entry.name, compiledIgnores)) continue;

    // Flag VCS dirs (.git/, .svn/, .hg/) even on directory entries
    if (entry.isDir) {
      if (VCS_BLOCK_RE.test(entry.name)) {
        findings.push({
          severity: "block",
          rule: "vcs_metadata",
          entry: entry.name,
          bytes: 0,
          message: "Version control metadata directory is included in release artifact",
          fix: "Remove VCS folders from publish scope using package.json files[] or build output filtering.",
        });
      }
      continue;
    }

    fileCount += 1;
    totalBytes += entry.size;

    const baseName = path.posix.basename(entry.name).toLowerCase();

    // 1. VCS metadata files
    if (VCS_BLOCK_RE.test(entry.name)) {
      findings.push({
        severity: "block",
        rule: "vcs_metadata",
        entry: entry.name,
        bytes: entry.size,
        message: "Version control metadata file included in artifact",
        fix: "Exclude .git, .svn, and .hg from published files.",
      });
      continue;
    }

    // 2. macOS junk
    if (DS_STORE_RE.test(entry.name)) {
      findings.push({
        severity: "warn",
        rule: "os_junk",
        entry: entry.name,
        bytes: entry.size,
        message: "macOS .DS_Store metadata included in artifact",
        fix: "Add .DS_Store to .npmignore or package.json files[].",
      });
      continue;
    }

    // 3. Secret dotfiles / credential filenames
    if (!ALLOWLIST_DOTFILES.has(baseName)) {
      let matchedSecretFile = false;
      for (const rule of SECRET_FILENAME_RULES) {
        if (rule.re.test(entry.name)) {
          findings.push({
            severity: "block",
            rule: `secret_file_${rule.id}`,
            entry: entry.name,
            bytes: entry.size,
            message: `${rule.label} (${formatBytes(entry.size)})`,
            fix: "Remove this file from published artifacts and rotate any credentials it contained.",
          });
          matchedSecretFile = true;
          break;
        }
      }
      if (matchedSecretFile) continue;
    }

    // 4. Database dumps
    if (DB_DUMP_BLOCK_RE.test(entry.name)) {
      findings.push({
        severity: "block",
        rule: "database_dump",
        entry: entry.name,
        bytes: entry.size,
        message: `Database file or dump included in artifact (${formatBytes(entry.size)})`,
        fix: "Remove database files and dumps from release output.",
      });
      continue;
    }

    // 5. Source maps (.map)
    if (entry.name.toLowerCase().endsWith(".map")) {
      if (entry.size <= MAX_SOURCEMAP_PARSE_BYTES) {
        let buf;
        try {
          buf = entry.getBuffer();
        } catch {
          buf = null;
        }
        if (buf && buf.length > 0) {
          findings.push(inspectSourceMap(entry, buf));
          continue;
        }
      }
      findings.push({
        severity: "warn",
        rule: "sourcemap_exposed",
        entry: entry.name,
        bytes: entry.size,
        message: `Large source map included in artifact (${formatBytes(entry.size)})`,
        fix: "Exclude *.map from published artifacts unless required.",
      });
      continue;
    }

    // 6. Content scans for text files <= 4 MB (keys, tokens, SQL INSERT dumps)
    const shouldInspectContent =
      entry.size > 0 &&
      entry.size <= MAX_TEXT_SCAN_BYTES &&
      (TEXT_EXT_RE.test(entry.name) || KEY_EXT_RE.test(entry.name) || DB_SQL_RE.test(entry.name) || baseName.startsWith(".env"));

    if (!shouldInspectContent) continue;

    let buf;
    try {
      buf = entry.getBuffer();
    } catch {
      continue;
    }
    if (!buf || buf.length === 0 || !isProbablyText(buf)) continue;

    const text = buf.toString("utf8");

    // 6a. SQL dump with INSERT/COPY statements
    if (DB_SQL_RE.test(entry.name) && /\b(?:INSERT\s+INTO|COPY\s+\S+\s+FROM\s+stdin)\b/i.test(text)) {
      findings.push({
        severity: "block",
        rule: "sql_data_dump",
        entry: entry.name,
        bytes: entry.size,
        message: `SQL file contains data dump statements (${formatBytes(entry.size)})`,
        fix: "Exclude SQL data dumps from release artifacts.",
      });
    }

    // 6b. Private key headers (never print key body; warn in docs, block in code/config/keys)
    const isDocFile = DOC_EXT_RE.test(entry.name);
    if (PRIVATE_KEY_HEADER_RE.test(text)) {
      findings.push({
        severity: isDocFile ? "warn" : "block",
        rule: "private_key_header",
        entry: entry.name,
        bytes: entry.size,
        message: isDocFile
          ? "Documentation file contains a PEM/OpenSSH private key header example (content redacted)"
          : "Contains a PEM/OpenSSH private key header (content redacted)",
        fix: isDocFile
          ? "Confirm this is a placeholder example and not a real private key."
          : "Remove the private key from build output and rotate it immediately.",
      });
      continue;
    }

    // 6c. High-confidence provider token patterns (redacted hash + length only)
    for (const pattern of TOKEN_PATTERNS) {
      pattern.re.lastIndex = 0;
      const seen = new Set();
      let match;
      while ((match = pattern.re.exec(text)) !== null) {
        const value = match[1];
        if (pattern.ignore(value)) continue;
        const meta = redactToken(value);
        if (seen.has(meta)) continue;
        seen.add(meta);
        findings.push({
          severity: isDocFile ? "warn" : "block",
          rule: `token_${pattern.id}`,
          entry: entry.name,
          bytes: entry.size,
          message: `Possible ${pattern.provider} (${meta})${isDocFile ? " in documentation file" : ""}`,
          fix: isDocFile
            ? "Confirm this is a placeholder example and not a live credential."
            : "Remove the credential from the built artifact and rotate the key.",
        });
      }
    }
  }

  if (maxBytes !== null && totalBytes > maxBytes) {
    findings.push({
      severity: "block",
      rule: "archive_size_exceeded",
      entry: targetLabel,
      bytes: totalBytes,
      message: `Total artifact size ${formatBytes(totalBytes)} exceeds --max-bytes ${formatBytes(maxBytes)}`,
      fix: "Trim unnecessary files, source maps, or fixtures from the release artifact.",
    });
  }

  const blockCount = findings.filter((f) => f.severity === "block").length;
  const warnCount = findings.filter((f) => f.severity === "warn").length;
  const decision = blockCount > 0 || (strict && warnCount > 0) ? "BLOCK" : "SHIP";
  const elapsedMs = Number((performance.now() - start).toFixed(2));

  return {
    target: targetLabel,
    targetType,
    decision,
    fileCount,
    totalBytes,
    blockCount,
    warnCount,
    elapsedMs,
    findings,
  };
}

export function scanTarget(targetPath, options = {}) {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Target does not exist: ${targetPath}`);
  }
  const stat = fs.statSync(abs);
  const label = options.displayLabel || targetPath;

  if (stat.isDirectory()) {
    return scanEntries(label, "directory", walkDirectory(abs), options);
  }

  const lower = abs.toLowerCase();
  const buf = fs.readFileSync(abs);

  if (lower.endsWith(".tgz") || lower.endsWith(".tar.gz") || lower.endsWith(".tar")) {
    return scanEntries(label, "tarball", parseTarEntries(buf), options);
  }

  if (lower.endsWith(".whl") || lower.endsWith(".zip")) {
    return scanEntries(label, "zip", parseZipEntries(buf), options);
  }

  throw new Error(`Unsupported target type (expected directory, .tgz, .tar.gz, .tar, .whl, or .zip): ${targetPath}`);
}

export function detectDefaultTargets(cwd = process.cwd()) {
  const found = [];
  const candidateDirs = ["dist", "build", "out", ".next"];
  for (const dir of candidateDirs) {
    const full = path.join(cwd, dir);
    if (fs.existsSync(full) && fs.statSync(full).isDirectory()) {
      found.push(dir);
    }
  }
  for (const name of fs.readdirSync(cwd)) {
    if (/\.(?:tgz|tar\.gz|whl)$/i.test(name)) {
      found.push(name);
    }
  }
  return found;
}
