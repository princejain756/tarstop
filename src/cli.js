import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { detectDefaultTargets, formatBytes, loadIgnoreFile, scanTarget } from "./scanner.js";

function parseArgs(argv) {
  const options = {
    targets: [],
    pack: false,
    strict: false,
    json: false,
    ignore: [],
    maxBytes: null,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "-h" || arg === "--help") {
      options.help = true;
    } else if (arg === "--pack") {
      options.pack = true;
    } else if (arg === "--strict") {
      options.strict = true;
    } else if (arg === "--json") {
      options.json = true;
    } else if (arg === "--ignore") {
      const next = argv[++i];
      if (!next) throw new Error("--ignore requires a glob pattern");
      options.ignore.push(next);
    } else if (arg === "--max-bytes") {
      const next = argv[++i];
      const num = Number(next);
      if (!Number.isFinite(num) || num <= 0) {
        throw new Error("--max-bytes requires a positive integer");
      }
      options.maxBytes = num;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag: ${arg}`);
    } else {
      options.targets.push(arg);
    }
  }

  return options;
}

function printHelp() {
  console.log(`tarstop - inspect only what is about to ship (npm tarballs, wheels, dist/ folders)

Usage:
  tarstop [paths...] [options]
  tarstop --pack [options]

Options:
  --pack            Run 'npm pack' into a temp folder and inspect the exact publish tarball
  --strict          Treat WARN findings (e.g. .map without sourcesContent) as BLOCK
  --json            Emit machine-readable JSON
  --ignore <glob>   Ignore matching entry paths (repeatable; also reads .tarstopignore)
  --max-bytes <n>   Block if total artifact size exceeds <n> bytes
  -h, --help        Show this help

Exit codes:
  0  SHIP (no blocking findings)
  1  BLOCK (at least one blocking finding, or warning under --strict)
  2  Usage or target error`);
}

function formatHumanReport(report) {
  const lines = [];
  const badge = report.decision === "BLOCK" ? "BLOCK" : "SHIP";
  lines.push(
    `[${badge}] ${report.target} (${report.targetType}, ${report.fileCount} files, ${formatBytes(report.totalBytes)}, ${report.elapsedMs}ms)`
  );

  if (report.findings.length === 0) {
    lines.push("  Clean. No exposed source maps, secret files, VCS metadata, DB dumps, or high-confidence tokens.");
    return lines.join("\n");
  }

  for (const f of report.findings) {
    const sev = f.severity.toUpperCase();
    lines.push(`  ${sev.padEnd(5)} ${f.rule} -> ${f.entry}`);
    lines.push(`        ${f.message}`);
  }

  lines.push(
    `  Summary: ${report.blockCount} block, ${report.warnCount} warn`
  );
  return lines.join("\n");
}

function runPackScan(cwd, scanOptions) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "tarstop-pack-"));
  try {
    const out = execFileSync("npm", ["pack", "--pack-destination", tmpDir, "--json"], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    const parsed = JSON.parse(out);
    const filename = Array.isArray(parsed) && parsed[0]?.filename;
    if (!filename) {
      throw new Error("npm pack did not report a tarball filename");
    }
    const tarballPath = path.join(tmpDir, filename);
    return scanTarget(tarballPath, { ...scanOptions, displayLabel: `npm pack (${filename})` });
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function main(argv = process.argv.slice(2)) {
  let options;
  try {
    options = parseArgs(argv);
  } catch (err) {
    console.error(`tarstop error: ${err.message}`);
    return 2;
  }

  if (options.help) {
    printHelp();
    return 0;
  }

  const ignore = [...loadIgnoreFile(process.cwd()), ...options.ignore];
  const scanOptions = {
    strict: options.strict,
    ignore,
    maxBytes: options.maxBytes,
  };

  const reports = [];
  try {
    if (options.pack) {
      reports.push(runPackScan(process.cwd(), scanOptions));
    }

    const targets = options.targets.length > 0
      ? options.targets
      : (options.pack ? [] : detectDefaultTargets(process.cwd()));

    if (reports.length === 0 && targets.length === 0) {
      console.error("tarstop error: no release target found. Pass a path (dist/, app.tgz, pkg.whl) or --pack.");
      return 2;
    }

    for (const target of targets) {
      reports.push(scanTarget(target, scanOptions));
    }
  } catch (err) {
    console.error(`tarstop error: ${err.message}`);
    return 2;
  }

  const blocked = reports.some((r) => r.decision === "BLOCK");
  if (options.json) {
    console.log(JSON.stringify({ decision: blocked ? "BLOCK" : "SHIP", reports }, null, 2));
  } else {
    console.log(reports.map(formatHumanReport).join("\n\n"));
  }

  return blocked ? 1 : 0;
}
