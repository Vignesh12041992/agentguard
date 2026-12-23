// Build standalone agentguard-proxy and agentguard-hook binaries for the current OS/arch.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';
import pkg from '@yao-pkg/pkg';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outDir = path.join(root, 'dist-bin');
const buildDir = path.join(outDir, '.build');
const defaultPolicy = fs.readFileSync(path.join(root, 'agentguard.yaml'), 'utf8');

const pkgPlatform = process.platform === 'darwin' ? 'macos' : process.platform === 'win32' ? 'win' : process.platform;
const target = process.env.PKG_TARGET || `node22-${pkgPlatform}-${process.arch}`;
const [, targetOs, targetArch] = target.split('-');
const platformName = targetOs === 'macos' ? 'darwin' : targetOs === 'win' ? 'win32' : targetOs;
const ext = platformName === 'win32' ? '.exe' : '';

const shared = {
  bundle: true,
  platform: 'node',
  format: 'cjs',
  target: 'node22',
  absWorkingDir: root,
  external: ['@napi-rs/keyring'],
  define: { __DEFAULT_POLICY__: JSON.stringify(defaultPolicy) },
  logOverride: { 'empty-import-meta': 'silent' },
};

const entries = {
  proxy: `
    import { main } from './src/index.ts';
    main().catch((err) => {
      console.error('AgentGuard: ' + (err instanceof Error ? err.message : err));
      process.exit(1);
    });
  `,
  hook: `
    import { runHook } from './src/firewall/hook-guard.ts';
    try {
      runHook();
    } catch (err) {
      console.error('BLOCKED by AgentGuard (failing closed): ' + (err instanceof Error ? err.message : err));
      process.exitCode = 2;
    }
  `,
};

fs.rmSync(buildDir, { recursive: true, force: true });
fs.mkdirSync(buildDir, { recursive: true });

try {
  for (const [name, source] of Object.entries(entries)) {
    console.log(`Bundling ${name}...`);
    await esbuild.build({
      ...shared,
      stdin: { contents: source, resolveDir: root, loader: 'ts' },
      outfile: path.join(buildDir, `${name}.cjs`),
    });
  }

  for (const name of Object.keys(entries)) {
    const output = path.join(outDir, `agentguard-${name}-${platformName}-${targetArch}${ext}`);
    console.log(`Packaging ${path.basename(output)} (${target})...`);
    await pkg.exec({
      input: path.join(buildDir, `${name}.cjs`),
      targets: [target],
      output,
      compress: 'GZip',
      fallbackToSource: true,
    });
    console.log(`Built ${path.relative(root, output)}`);
  }
} finally {
  fs.rmSync(buildDir, { recursive: true, force: true });
}
