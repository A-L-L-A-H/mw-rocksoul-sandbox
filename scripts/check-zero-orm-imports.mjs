#!/usr/bin/env node
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FORBIDDEN_PATTERN = /@moonwitness\/orm-[a-z0-9-]*/giu;
const SOURCE_EXTENSIONS = new Set(['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs']);
const SCAN_DIRS = ['src', 'tests'];

function parseRootArg(argv) {
  const idx = argv.indexOf('--root');
  if (idx !== -1 && typeof argv[idx + 1] === 'string' && argv[idx + 1].trim() !== '') {
    return path.resolve(argv[idx + 1]);
  }
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(scriptDir, '..');
}

async function collectFiles(dirPath) {
  const results = [];
  let entries;
  try {
    entries = await readdir(dirPath, { withFileTypes: true });
  } catch (error) {
    if (error && typeof error === 'object' && 'code' in error && error.code === 'ENOENT') {
      return results;
    }
    throw error;
  }
  for (const entry of entries) {
    if (['node_modules', 'dist', '.git'].includes(entry.name)) continue;
    const fullPath = path.join(dirPath, entry.name);
    if (entry.isDirectory()) results.push(...(await collectFiles(fullPath)));
    else if (entry.isFile() && SOURCE_EXTENSIONS.has(path.extname(entry.name))) results.push(fullPath);
  }
  return results.sort();
}

async function scanFiles(rootDir, violations) {
  const srcDir = path.join(rootDir, 'src');
  const srcStat = await stat(srcDir).catch(() => null);
  if (!srcStat || !srcStat.isDirectory()) {
    console.error(`[check-zero-orm-imports] Missing src/ directory at ${srcDir}`);
    process.exit(1);
  }
  const files = [];
  for (const dir of SCAN_DIRS) files.push(...(await collectFiles(path.join(rootDir, dir))));
  for (const filePath of files) {
    const lines = (await readFile(filePath, 'utf8')).split(/\r?\n/u);
    lines.forEach((line, index) => {
      if (line.match(FORBIDDEN_PATTERN)) {
        violations.push({
          file: path.relative(rootDir, filePath).replaceAll('\\', '/'),
          line: index + 1,
          snippet: line.trim(),
        });
      }
    });
  }
  return files;
}

async function scanPackage(rootDir, violations) {
  const pkgRaw = await readFile(path.join(rootDir, 'package.json'), 'utf8').catch(() => null);
  if (pkgRaw === null) return false;
  const pkg = JSON.parse(pkgRaw);
  for (const section of ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies']) {
    const deps = pkg[section];
    if (!deps || typeof deps !== 'object') continue;
    for (const depName of Object.keys(deps)) {
      if (/^@moonwitness\/orm-/iu.test(depName)) {
        violations.push({ file: 'package.json', line: 0, snippet: `${section}.${depName}` });
      }
    }
  }
  return true;
}

function reportViolations(violations) {
  if (violations.length === 0) return;
  console.error(
    `[check-zero-orm-imports] FAIL: found ${violations.length} forbidden "@moonwitness/orm-*" reference(s):`,
  );
  for (const violation of violations) {
    const loc = violation.line > 0 ? `${violation.file}:${violation.line}` : violation.file;
    console.error(`  - ${loc}: ${violation.snippet}`);
  }
  process.exit(1);
}

async function main() {
  const rootDir = parseRootArg(process.argv.slice(2));
  const violations = [];
  const files = await scanFiles(rootDir, violations);
  const hasPackage = await scanPackage(rootDir, violations);
  reportViolations(violations);
  console.log(JSON.stringify({
    ok: true,
    scannedFiles: files.length + (hasPackage ? 1 : 0),
    violationCount: 0,
    message: 'Zero @moonwitness/orm-* imports detected.',
  }, null, 2));
}

await main();
