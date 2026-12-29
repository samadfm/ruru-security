import { build, context } from 'esbuild';
import { copyFileSync, mkdirSync, existsSync, readdirSync } from 'fs';
import { join, resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const isWatch = process.argv.includes('--watch');
const outDir = resolve(__dirname, 'dist');
const publicDir = resolve(__dirname, 'public');

async function copyPublic() {
  if (!existsSync(outDir)) {
    mkdirSync(outDir, { recursive: true });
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

  copyRecursive(publicDir, outDir);
}

async function buildExtension() {
  await copyPublic();

  const entryPoints = [
    'src/background/index.ts',
    'src/content/index.ts',
    'src/popup/index.tsx',
    'src/options/index.tsx',
    'src/shared/inpage.ts'
  ].map(p => resolve(__dirname, p));

  const buildOptions = {
    entryPoints,
    bundle: true,
    outdir: outDir,
    format: 'esm',
    target: 'chrome110',
    platform: 'browser',
    sourcemap: true,
    splitting: false,
    treeShaking: true,
    minify: !isWatch,
    loader: {
      '.ts': 'ts',
      '.tsx': 'tsx',
      '.css': 'css',
      '.wasm': 'file'
    },
    define: {
      'process.env.NODE_ENV': isWatch ? '"development"' : '"production"',
      'global': 'globalThis',
      'process.browser': 'true'
    },
    inject: [resolve(__dirname, 'src/shared/polyfills.ts')],
    external: ['crypto', 'libsodium-wrappers', 'otplib'],
    mainFields: ['browser', 'module', 'main'],
    conditions: ['browser', 'module', 'import']
  };

  if (isWatch) {
    const ctx = await context(buildOptions);
    await ctx.watch();
    console.log('Watching for changes...');
    ctx.on('rebuild', (result) => {
      if (result.errors.length > 0) {
        console.error('Rebuild failed:', result.errors);
      } else {
        console.log('Rebuild succeeded');
      }
    });
  } else {
    await build(buildOptions);
    console.log('Build complete:', outDir);
  }
}

buildExtension().catch(() => process.exit(1));