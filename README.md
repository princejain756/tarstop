# tarstop

Zero-dependency pre-publish inspector for npm tarballs (`.tgz`), Python wheels (`.whl`), `.zip` archives, and `dist/` folders. It checks only the bytes you are about to ship and prints `SHIP` or `BLOCK` without echoing secret values or embedded source code.

```bash
npx -y github:princejain756/tarstop --pack
```

Or point it straight at a build directory or archive:

```bash
npx -y github:princejain756/tarstop dist/
npx -y github:princejain756/tarstop my-pkg-1.0.0.tgz
npx -y github:princejain756/tarstop my_pkg-0.1.0-py3-none-any.whl
```

## Why this exists

Source-repo scanners look at your git tree and commit history. Mistakes still slip into release artifacts: `.map` files with `sourcesContent` sitting inside `dist/`, a stray `.env` or `.npmrc`, a local SQLite database, `.git/config`, or a real key bundled into JS. `tarstop` parses `.tar`/`.tgz` (POSIX ustar, GNU LongLink, PAX) and `.whl`/`.zip` purely with Node built-ins (`zlib`, `fs`, `crypto`), never extracts anything to disk, and prints only redacted metadata (`len=N, sha256=first8`).

## Benchmark (12 public npm tarballs)

Run with `tarstop --json *.tgz` across 12 current npm releases (2,804 files, 16.45 MB uncompressed) on an Apple M4 Mac mini:

| Package | Files | Size | Time | Decision | Findings |
| --- | ---: | ---: | ---: | --- | --- |
| `axios-1.22.0.tgz` | 94 | 2247.9 KB | 6.3 ms | `BLOCK` | 2 `.map` files with `sourcesContent`: `package/dist/axios.min.js.map` (316,050 B), `package/dist/esm/axios.min.js.map` (303,176 B) |
| `dotenv-18.0.10.tgz` | 8 | 50.0 KB | 0.1 ms | `SHIP` | 1 `WARN`: `package/README.md` example private key header (docs warn, do not block) |
| `zod-4.6.7.tgz` | 840 | 6004.8 KB | 13.0 ms | `SHIP` | clean |
| `fastify-5.12.10.tgz` | 371 | 3062.5 KB | 8.0 ms | `SHIP` | clean |
| `vitest-5.1.2.tgz` | 106 | 2835.4 KB | 6.7 ms | `SHIP` | clean |
| `lodash-4.18.1.tgz` | 1051 | 1380.6 KB | 6.6 ms | `SHIP` | clean |
| `pino-10.4.0.tgz` | 203 | 689.2 KB | 2.0 ms | `SHIP` | clean |
| `commander-15.1.0.tgz` | 12 | 202.2 KB | 0.5 ms | `SHIP` | clean |
| `react-19.3.1.tgz` | 27 | 174.5 KB | 0.4 ms | `SHIP` | clean |
| `express-5.3.0.tgz` | 10 | 74.8 KB | 0.2 ms | `SHIP` | clean |
| `uuid-14.0.3.tgz` | 70 | 64.2 KB | 0.2 ms | `SHIP` | clean |
| `chalk-6.0.1.tgz` | 12 | 54.9 KB | 0.1 ms | `SHIP` | clean |

Total runtime across all 12 archives: **44.2 ms**.

Note on `axios-1.22.0.tgz`: axios is open-source, so shipping source maps with `sourcesContent` is not a secret leak. The benchmark shows the tool catches 619 KB of embedded original source inside a shipped tarball without false-blocking the 10 clean packages or `dotenv`'s README example.

## What it checks

- **`sourcemap_with_sources` (`BLOCK`)**: `.map` files containing non-empty `sourcesContent` arrays.
- **`sourcemap_exposed` (`WARN`, `BLOCK` with `--strict`)**: `.map` files without `sourcesContent`.
- **`secret_file_*` (`BLOCK`)**: `.env` (allows `.env.example`, `.env.sample`, `.env.template`, `.env.dist`, `.env.schema`), `.npmrc`, `.pypirc`, `.netrc`, `.htpasswd`, `.pgpass`, `.my.cnf`, `.aws/credentials`, `.docker/config.json`, `terraform.tfstate`, `kubeconfig`, `id_rsa`/`id_ed25519`, `*.p12`/`*.pfx`/`*.jks`, `service-account*.json`.
- **`vcs_metadata` (`BLOCK`)**: `.git/`, `.svn/`, `.hg/` entries. `.DS_Store` triggers `WARN`.
- **`database_dump` / `sql_data_dump` (`BLOCK`)**: `*.sqlite`, `*.sqlite3`, `*.db`, `*.dump`, `*.sql.gz`, and `*.sql` containing `INSERT INTO` or `COPY ... FROM stdin`.
- **`private_key_header` (`BLOCK` in code/config/keys, `WARN` in `.md`/`.mdx`/`.rst`)**: PEM/OpenSSH private key headers, content redacted.
- **`token_*` (`BLOCK` in code/config/keys, `WARN` in docs)**: AWS (`AKIA...`, ignoring `AKIAIOSFODNN7EXAMPLE`), GitHub (`ghp_...`, `github_pat_...`), Slack (`xox...`), Stripe live secret (`sk_live_...`), Anthropic (`sk-ant-api03-...`), OpenAI (`sk-proj-...`), Google API (`AIza...`), SendGrid (`SG....`).

## Flags and CI usage

```json
{
  "scripts": {
    "prepublishOnly": "npx -y github:princejain756/tarstop --pack"
  }
}
```

- `--pack`: runs `npm pack` into a temp directory, scans the exact publish tarball, and deletes the temp tarball.
- `--strict`: turns `WARN` findings into `BLOCK` (exit `1`).
- `--json`: prints machine-readable JSON.
- `--ignore <glob>`: skips matching paths (repeatable; also reads `.tarstopignore`).
- `--max-bytes <n>`: blocks if total artifact size exceeds `<n>` bytes.

Exit codes: `0` (`SHIP`), `1` (`BLOCK`), `2` (usage or target error).

## Local tests

```bash
npm test
```

Runs 10 unit and integration tests using Node's built-in test runner (`node:test`). Requires Node.js 18+.

## License

MIT
