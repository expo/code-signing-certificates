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
// esbuild reports inputs relative to the build directory. Resolve each package
// from its actual input, including hoisted and nested node_modules locations.
const packages = new Map();
for (const input of Object.keys(metafile.inputs)) {
  if (input.startsWith('src/')) continue;
  const match = /^((?:.*\/)?node_modules\/)((?:@[^/]+\/)?[^/]+)\//.exec(input);
  if (!match) throw new Error('Cannot locate bundled dependency: ' + input);
  const [, parent, name] = match;
  const dir = path.resolve(parent, name);
  if (packages.has(name) && packages.get(name) !== dir) {
    throw new Error('Multiple copies of bundled dependency: ' + name);
  }
  packages.set(name, dir);
}

const notices = Array.from(packages)
  .sort(([a], [b]) => a.localeCompare(b))
  .map(([name, dir]) => {
    const license = name === 'tslib' ? 'LICENSE.txt' : 'LICENSE';
    const text = readFileSync(path.join(dir, license), 'utf8');
    if (!text.trim()) throw new Error('Empty license for ' + name);
    return name + '\n' + text;
  });
writeFileSync(path.join(outdir, 'NOTICE.txt'), notices.join('\n'));
