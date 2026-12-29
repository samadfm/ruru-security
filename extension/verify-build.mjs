import { build } from 'esbuild';
import { copyFileSync, mkdirSync, existsSync, readdirSync, rmSync, readFileSync } from 'fs';
import { join, resolve, dirname, relative } from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const outDir1 = resolve(__dirname, 'dist-verify-1');
const outDir2 = resolve(__dirname, 'dist-verify-2');
const publicDir = resolve(__dirname, 'public');
const manifestPath = resolve(__dirname, 'public/manifest.json');

async function copyPublic(destDir) {
  if (!existsSync(destDir)) {
    mkdirSync(destDir, { recursive: true });
  }

  function copyRecursive(src, dest) {
    const entries = readdirSync(src, { withFileTypes: true });
    for (const entry of entries) {
      const srcPath = join(src, entry.name);
      const destPath = join(dest, entry.name);
      if (entry.isDirectory()) {
        mkdirSync(destPath, { recursive: true });
        copyRecursive(srcPath, destPath);
      } else {
        copyFileSync(srcPath, destPath);
      }
    }
  }

  copyRecursive(publicDir, destDir);
}

async function buildExtension(outDir) {
  await copyPublic(outDir);

  const entryPoints = [
    'src/background/index.ts',
    'src/content/index.ts',
    'src/popup/index.tsx',
    'src/options/index.tsx',
    'src/shared/inpage.ts'
  ].map(p => resolve(__dirname, p));

  await build({
    entryPoints,
    bundle: true,
    outdir: outDir,
    format: 'esm',
    target: 'chrome110',
    platform: 'browser',
    sourcemap: false,
    splitting: false,
    treeShaking: true,
    minify: true,
    loader: {
      '.ts': 'ts',
      '.tsx': 'tsx',
      '.css': 'css',
      '.wasm': 'file'
    },
    define: {
      'process.env.NODE_ENV': '"production"',
      'global': 'globalThis',
      'process.browser': 'true'
    },
    inject: [resolve(__dirname, 'src/shared/polyfills.ts')],
    external: ['crypto', 'libsodium-wrappers', 'otplib'],
    mainFields: ['browser', 'module', 'main'],
    conditions: ['browser', 'module', 'import']
  });
}

function getAllFiles(dir, prefix = '') {
  const files = [];
  const entries = readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    const relPath = join(prefix, entry.name);
    if (entry.isDirectory()) {
      files.push(...getAllFiles(fullPath, relPath));
    } else {
      files.push(relPath);
    }
  }
  return files.sort();
}

function hashFile(filePath) {
  const content = readFileSync(filePath);
  return crypto.createHash('sha256').update(content).digest('hex');
}

function validateManifest() {
  const content = readFileSync(manifestPath, 'utf-8');
  const manifest = JSON.parse(content);

  if (manifest.externally_connectable) {
    throw new Error('Manifest contains externally_connectable key (INV-MANIFEST-1 violation)');
  }

  const hostPermissions = manifest.host_permissions ?? [];
  const optionalHostPermissions = manifest.optional_host_permissions ?? [];
  const allHostPerms = [...hostPermissions, ...optionalHostPermissions];

  const wildcardPatterns = [
    '<all_urls>',
    '*://*/*',
    'http://*/*',
    'https://*/*',
  ];

  for (const pattern of allHostPerms) {
    if (wildcardPatterns.includes(pattern)) {
      throw new Error(`Manifest contains wildcard host_permission: ${pattern} (INV-MANIFEST-2 violation)`);
    }
    if (pattern.match(/^\*:\/\/.*\/\*$/)) {
      throw new Error(`Manifest contains wildcard host_permission pattern: ${pattern} (INV-MANIFEST-2 violation)`);
    }
    if (pattern.match(/^https?:\/\/.*\/\*$/)) {
      throw new Error(`Manifest contains wildcard host_permission pattern: ${pattern} (INV-MANIFEST-2 violation)`);
    }
  }

  const contentScripts = manifest.content_scripts ?? [];
  for (const script of contentScripts) {
    const matches = script.matches ?? [];
    if (matches.includes('<all_urls>')) {
      throw new Error('Manifest content_scripts contains <all_urls> (INV-MANIFEST-2 violation)');
    }
  }

  const csp = manifest.content_security_policy?.extension_pages ?? '';
  if (!csp.includes("script-src 'self'")) {
    throw new Error('Manifest CSP missing script-src \'self\'');
  }
  if (!csp.includes("object-src 'self'")) {
    throw new Error('Manifest CSP missing object-src \'self\'');
  }
  const hasFrameAncestors = csp.includes("frame-ancestors 'none'") || csp.includes("frame-ancestors 'self'");
  if (!hasFrameAncestors) {
    throw new Error('Manifest CSP missing frame-ancestors directive');
  }

  console.log('Manifest validation passed');
}

async function verifyBuild() {
  console.log('Validating manifest...');
  validateManifest();

  console.log('Building first time...');
  if (existsSync(outDir1)) rmSync(outDir1, { recursive: true });
  await buildExtension(outDir1);

  console.log('Building second time...');
  if (existsSync(outDir2)) rmSync(outDir2, { recursive: true });
  await buildExtension(outDir2);

  const files1 = getAllFiles(outDir1);
  const files2 = getAllFiles(outDir2);

  if (files1.length !== files2.length) {
    console.error('File count mismatch:', files1.length, 'vs', files2.length);
    console.error('First build files:', files1);
    console.error('Second build files:', files2);
    process.exit(1);
  }

  let allMatch = true;
  for (const file of files1) {
    const hash1 = hashFile(join(outDir1, file));
    const hash2 = hashFile(join(outDir2, file));
    if (hash1 !== hash2) {
      console.error(`MISMATCH: ${file}`);
      console.error(`  First:  ${hash1}`);
      console.error(`  Second: ${hash2}`);
      allMatch = false;
    } else {
      console.log(`OK: ${file}`);
    }
  }

  if (files1.length > 0) {
    const missingInSecond = files1.filter(f => !files2.includes(f));
    const missingInFirst = files2.filter(f => !files1.includes(f));
    if (missingInSecond.length > 0) {
      console.error('Files missing in second build:', missingInSecond);
      allMatch = false;
    }
    if (missingInFirst.length > 0) {
      console.error('Files missing in first build:', missingInFirst);
      allMatch = false;
    }
  }

  if (!allMatch) {
    console.error('\nBUILD VERIFICATION FAILED: Outputs are not reproducible');
    process.exit(1);
  }

  console.log('\nBUILD VERIFICATION PASSED: All outputs are reproducible');
}

verifyBuild().catch(err => {
  console.error('Build verification error:', err);
  process.exit(1);
});