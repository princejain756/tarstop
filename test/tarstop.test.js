import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import zlib from "node:zlib";
import { parseTarEntries } from "../src/tar.js";
import { parseZipEntries } from "../src/zip.js";
import { scanTarget } from "../src/scanner.js";

const BIN = path.resolve(import.meta.dirname, "../bin/tarstop.js");

function makeTmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "tarstop-test-"));
}

function buildTarHeader(name, size, typeFlag = "0") {
  const header = Buffer.alloc(512, 0);
  header.write(name.slice(0, 100), 0, "utf8");
  header.write("0000644\0", 100, "ascii");
  header.write("0000000\0", 108, "ascii");
  header.write("0000000\0", 116, "ascii");
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, "ascii");
  header.write("00000000000\0", 136, "ascii");
  header.write("        ", 148, "ascii");
  header.write(typeFlag, 156, "ascii");
  header.write("ustar\0", 257, "ascii");
  header.write("00", 263, "ascii");
  let sum = 0;
  for (let i = 0; i < 512; i++) sum += header[i];
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, "ascii");
  return header;
}

function buildTarGz(files) {
  const chunks = [];
  for (const { name, content } of files) {
    const data = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    if (name.length > 100) {
      const longBuf = Buffer.from(`${name}\0`, "utf8");
      chunks.push(buildTarHeader("././@LongLink", longBuf.length, "L"));
      chunks.push(longBuf);
      const pad = (512 - (longBuf.length % 512)) % 512;
      if (pad) chunks.push(Buffer.alloc(pad, 0));
    }
    chunks.push(buildTarHeader(name, data.length, "0"));
    chunks.push(data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad, 0));
  }
  chunks.push(Buffer.alloc(1024, 0));
  return zlib.gzipSync(Buffer.concat(chunks));
}

function buildZip(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const { name, content, deflate = true } of files) {
    const nameBuf = Buffer.from(name, "utf8");
    const raw = Buffer.isBuffer(content) ? content : Buffer.from(content, "utf8");
    const comp = deflate ? zlib.deflateRawSync(raw) : raw;
    const method = deflate ? 8 : 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt32LE(comp.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    localParts.push(lfh, nameBuf, comp);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt32LE(comp.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + comp.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

function runCli(args, cwd) {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], {
      cwd,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, stdout, stderr: "" };
  } catch (err) {
    return {
      status: err.status ?? 1,
      stdout: err.stdout || "",
      stderr: err.stderr || "",
    };
  }
}

test("clean dist folder ships with exit code 0", () => {
  const dir = makeTmpDir();
  try {
    fs.writeFileSync(path.join(dir, "index.js"), "export const ok = 1;\n");
    fs.writeFileSync(path.join(dir, ".env.example"), "API_KEY=replace_me\n");
    fs.writeFileSync(path.join(dir, "aws-doc.txt"), "Example key AKIAIOSFODNN7EXAMPLE\n");
    const res = runCli([dir], dir);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /\[SHIP\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("blocks sourcemap with sourcesContent and never prints embedded source", () => {
  const dir = makeTmpDir();
  try {
    const secretSource = "const INTERNAL_FORMULA = 'SUPER_SECRET_ALPHA_999';";
    fs.writeFileSync(
      path.join(dir, "app.js.map"),
      JSON.stringify({
        version: 3,
        sources: ["../src/billing.ts"],
        sourcesContent: [secretSource],
        mappings: "AAAA",
      })
    );
    const res = runCli([dir], dir);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /\[BLOCK\]/);
    assert.match(res.stdout, /sourcemap_with_sources/);
    assert.equal(res.stdout.includes("SUPER_SECRET_ALPHA_999"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("warns on sourcemap without sourcesContent and blocks under --strict", () => {
  const dir = makeTmpDir();
  try {
    fs.writeFileSync(
      path.join(dir, "app.js.map"),
      JSON.stringify({ version: 3, sources: ["src/index.ts"], mappings: "AAAA" })
    );
    const warnRes = runCli([dir], dir);
    assert.equal(warnRes.status, 0);
    assert.match(warnRes.stdout, /\[SHIP\]/);
    assert.match(warnRes.stdout, /sourcemap_exposed/);

    const strictRes = runCli(["--strict", dir], dir);
    assert.equal(strictRes.status, 1);
    assert.match(strictRes.stdout, /\[BLOCK\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("blocks secret dotfiles, VCS metadata, and database dumps", () => {
  const dir = makeTmpDir();
  try {
    fs.mkdirSync(path.join(dir, ".git"), { recursive: true });
    fs.writeFileSync(path.join(dir, ".git", "config"), "[core]\n");
    fs.writeFileSync(path.join(dir, ".env"), "SECRET=123\n");
    fs.writeFileSync(path.join(dir, ".npmrc"), "//registry.npmjs.org/:_authToken=fake\n");
    fs.writeFileSync(path.join(dir, "data.sqlite"), "SQLite format 3\0");
    fs.writeFileSync(path.join(dir, "seed.sql"), "INSERT INTO users VALUES (1, 'a@b.com');\n");

    const report = scanTarget(dir);
    assert.equal(report.decision, "BLOCK");
    const rules = new Set(report.findings.map((f) => f.rule));
    assert.ok(rules.has("vcs_metadata"));
    assert.ok(rules.has("secret_file_env_file"));
    assert.ok(rules.has("secret_file_npmrc"));
    assert.ok(rules.has("database_dump"));
    assert.ok(rules.has("sql_data_dump"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("detects high-confidence tokens and private key headers with strict redaction", () => {
  const dir = makeTmpDir();
  try {
    const fakeStripe = ["sk", "live", "9999999999999999999999999999"].join("_");
    const fakeGithub = `ghp_${"A1b2C3d4E5f6".repeat(3)}`;
    const fakeAws = `AKIA${"Z8X7C6V5B4N3M2L1"}`;
    const fakePem = ["-----BEGIN", "PRIVATE KEY-----", "\nMIIEvgIBADANBg\n", "-----END", "PRIVATE KEY-----"].join(" ");

    fs.writeFileSync(path.join(dir, "bundle.js"), `const a="${fakeStripe}";const b="${fakeGithub}";const c="${fakeAws}";\n`);
    fs.writeFileSync(path.join(dir, "cert.pem"), fakePem);

    const res = runCli(["--json", dir], dir);
    assert.equal(res.status, 1);
    assert.equal(res.stdout.includes(fakeStripe), false);
    assert.equal(res.stdout.includes(fakeGithub), false);
    assert.equal(res.stdout.includes(fakeAws), false);
    assert.equal(res.stdout.includes("MIIEvgIBADANBg"), false);

    const parsed = JSON.parse(res.stdout);
    const rules = new Set(parsed.reports[0].findings.map((f) => f.rule));
    assert.ok(rules.has("token_stripe_live_secret"));
    assert.ok(rules.has("token_github_pat"));
    assert.ok(rules.has("token_aws_access_key"));
    assert.ok(rules.has("private_key_header"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("parses tar.gz with GNU LongLink (>100 chars) and blocks embedded sourcemap", () => {
  const dir = makeTmpDir();
  try {
    const longPath = `package/dist/${"nested/".repeat(16)}bundle.js.map`;
    assert.ok(longPath.length > 100);
    const tgz = buildTarGz([
      { name: "package/index.js", content: "export default 42;\n" },
      {
        name: longPath,
        content: JSON.stringify({ version: 3, sources: ["src/a.ts"], sourcesContent: ["secret()"] }),
      },
    ]);
    const tgzPath = path.join(dir, "pkg-1.0.0.tgz");
    fs.writeFileSync(tgzPath, tgz);

    const entries = parseTarEntries(tgz);
    assert.ok(entries.some((e) => e.name === longPath));

    const res = runCli([tgzPath], dir);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /sourcemap_with_sources/);
    assert.equal(res.stdout.includes("secret()"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("parses python wheel (.whl / zip deflate) and catches .env", () => {
  const dir = makeTmpDir();
  try {
    const whl = buildZip([
      { name: "pkg/__init__.py", content: "x = 1\n", deflate: true },
      { name: "pkg/.env", content: "DB_PASS=hidden\n", deflate: true },
      { name: "pkg/notes.txt", content: "hello\n", deflate: false },
    ]);
    const whlPath = path.join(dir, "pkg-0.1.0-py3-none-any.whl");
    fs.writeFileSync(whlPath, whl);

    const entries = parseZipEntries(whl);
    assert.equal(entries.length, 3);

    const res = runCli([whlPath], dir);
    assert.equal(res.status, 1);
    assert.match(res.stdout, /secret_file_env_file/);
    assert.equal(res.stdout.includes("DB_PASS=hidden"), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("honors .tarstopignore allowlist", () => {
  const dir = makeTmpDir();
  try {
    fs.writeFileSync(path.join(dir, "vendor.js.map"), JSON.stringify({ version: 3, sources: ["v.js"], sourcesContent: ["ok"] }));
    fs.writeFileSync(path.join(dir, ".tarstopignore"), "vendor.js.map\n");
    const res = runCli([dir], dir);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /\[SHIP\]/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("--pack scans exact npm pack output and cleans up temp tarball", () => {
  const dir = makeTmpDir();
  try {
    fs.writeFileSync(
      path.join(dir, "package.json"),
      JSON.stringify({ name: "demo-pack-test", version: "1.0.0", files: ["dist"] })
    );
    fs.mkdirSync(path.join(dir, "dist"));
    fs.writeFileSync(path.join(dir, "dist", "index.js"), "module.exports = 1;\n");
    const okRes = runCli(["--pack"], dir);
    assert.equal(okRes.status, 0);
    assert.match(okRes.stdout, /\[SHIP\] npm pack/);

    fs.writeFileSync(
      path.join(dir, "dist", "index.js.map"),
      JSON.stringify({ version: 3, sources: ["src/index.ts"], sourcesContent: ["const x = 1;"] })
    );
    const badRes = runCli(["--pack"], dir);
    assert.equal(badRes.status, 1);
    assert.match(badRes.stdout, /\[BLOCK\] npm pack/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("warns instead of blocking on private key example inside README.md", () => {
  const dir = makeTmpDir();
  try {
    const examplePem = ["-----BEGIN", "PRIVATE KEY-----", "\n...\n", "-----END", "PRIVATE KEY-----"].join(" ");
    fs.writeFileSync(path.join(dir, "README.md"), `Example:\n\`\`\`\n${examplePem}\n\`\`\`\n`);
    const res = runCli([dir], dir);
    assert.equal(res.status, 0);
    assert.match(res.stdout, /\[SHIP\]/);
    assert.match(res.stdout, /WARN  private_key_header/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
