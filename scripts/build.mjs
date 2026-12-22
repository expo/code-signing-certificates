import { build } from 'esbuild';
import { execFileSync } from 'node:child_process';
import { readFileSync, writeFileSync, rmSync } from 'node:fs';
import { createRequire, isBuiltin } from 'node:module';
import path from 'node:path';
import { parseArgs } from 'node:util';

const require = createRequire(import.meta.url);
const {
  values: { outDir: outdir },
} = parseArgs({ options: { outDir: { type: 'string', default: 'build' } } });
// Remove obsolete modules from earlier unbundled builds.
if (path.resolve(outdir) === path.resolve('build'))
  rmSync(outdir, { recursive: true, force: true });
execFileSync(
  process.execPath,
  [
    require.resolve('typescript/bin/tsc'),
    '-p',
    'tsconfig.build.json',
    '--emitDeclarationOnly',
    '--stripInternal',
    '--outDir',
    outdir,
  ],
  { stdio: 'inherit' }
);
for (const file of ['asn1', 'x509Generation', 'utils']) {
  rmSync(path.join(outdir, file + '.d.ts'));
}

// Each copy of asn1-schema owns a decorator registry. Ship one graph even when
// the consumer's package manager installs conflicting schema versions.
const { metafile } = await build({
  entryPoints: ['src/main.ts'],
  platform: 'node',
  target: 'node20',
  bundle: true,
  outdir,
  metafile: true,
  sourcemap: true,
});
for (const output of Object.values(metafile.outputs)) {
  for (const dependency of output.imports) {
    if (!isBuiltin(dependency.path)) throw new Error('Unbundled dependency: ' + dependency.path);
  }
}
const packages = new Set();
for (const input of Object.keys(metafile.inputs)) {
  if (!input.startsWith('node_modules/')) continue;
  const [, name] = /^node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(input);
  if (input.includes('/node_modules/')) throw new Error('Nested bundled dependency: ' + input);
  packages.add(name);
}

const notices = Array.from(packages)
  .sort((a, b) => a.localeCompare(b))
  .map((name) => {
    const dir = path.join('node_modules', name);
    const license = name === 'tslib' ? 'LICENSE.txt' : 'LICENSE';
    return name + '\n' + readFileSync(path.join(dir, license), 'utf8');
  });
writeFileSync(path.join(outdir, 'NOTICE.txt'), notices.join('\n'));
