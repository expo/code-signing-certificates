// Run with node --test scripts/packed-test.mjs after yarn install.
// Requires npm registry access or a warm cache, Yarn Classic, tar and openssl.
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  X509Certificate,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign,
  verify,
} from 'node:crypto';
import {
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createRequire, isBuiltin } from 'node:module';
import path from 'node:path';
import { after, before, mock, test } from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';

const root = fileURLToPath(new URL('../', import.meta.url));
const scratch = path.join(root, '.scratch');
mkdirSync(scratch, { recursive: true });
const work = realpathSync(mkdtempSync(path.join(scratch, 'pack-test-')));
const staging = path.join(work, 'staging');
const name = '@expo/code-signing-certificates';
const read = (file) => readFileSync(file, 'utf8');
const fixture = (file) => read(path.join(root, 'src/__tests__/fixtures', file));
const run = (cwd, command, args) =>
  execFileSync(command, args, { cwd, encoding: 'utf8', stdio: 'pipe' });
let tarball;

// PACKED_MODE=consumers runs only the installed runtime checks on the archive in
// PACKED_TARBALL. These checks need no development tools, so they also run on the minimum
// supported Node versions. Do not select them with a test name filter instead: a filter
// that matches no test still passes.
const mode = process.env.PACKED_MODE ?? 'all';
assert.ok(['all', 'consumers'].includes(mode), 'Unknown PACKED_MODE: ' + mode);
const consumersOnly = mode === 'consumers';
assert.ok(
  !consumersOnly || process.env.PACKED_TARBALL,
  'PACKED_MODE=consumers requires PACKED_TARBALL'
);
const toolingTest = consumersOnly ? () => {} : test;
const consumerTests = [];
const completedConsumerTests = [];
function consumerTest(title, check) {
  consumerTests.push(title);
  test(title, async () => {
    await check();
    completedConsumerTests.push(title);
  });
}

// The consumers live below the checkout. Node and TypeScript search ancestor directories,
// so they could find the repository's development dependencies and hide a broken package.
// The checks that use this function make such a lookup fail.
const inside = (parent, file) => {
  const relative = path.relative(parent, file);
  return !relative.startsWith('..') && !path.isAbsolute(relative);
};

after(() => {
  rmSync(work, { recursive: true, force: true });
  // A run in this mode passes only when every installed check ran and passed.
  if (consumersOnly) assert.deepEqual(completedConsumerTests, consumerTests);
});
before(() => {
  process.stdout.write(
    JSON.stringify({ node: process.version, openssl: process.versions.openssl, mode }) + '\n'
  );
  // Reuse the exact artifact built on Node 24 for the minimum-runtime checks.
  if (process.env.PACKED_TARBALL) {
    tarball = path.resolve(process.env.PACKED_TARBALL);
    assert.ok(statSync(tarball).isFile());
    return;
  }
  // Pack from a clean staging directory without touching the developer's build or keys.
  mkdirSync(staging);
  for (const item of [
    'package.json',
    'README.md',
    'LICENSE',
    '.gitignore',
    'src',
    'scripts',
    'tsconfig.json',
    'tsconfig.build.json',
  ]) {
    cpSync(path.join(root, item), path.join(staging, item), { recursive: true });
  }
  writeFileSync(path.join(staging, 'unrelated.txt'), 'must stay local');
  // Both packers must build from source with dependencies hoisted to the parent workspace.
  const [packed] = JSON.parse(run(staging, 'npm', ['pack', '--json', '--pack-destination', work]));
  tarball = path.join(work, packed.filename);
  if (process.env.PACKED_OUTPUT) cpSync(tarball, process.env.PACKED_OUTPUT);
});

const packedFiles = [
  'README.md',
  'LICENSE',
  'package.json',
  'build/main.js',
  'build/main.js.map',
  'build/main.d.ts',
  'build/x509.d.ts',
  'build/NOTICE.txt',
];
const packedFile = (archive, file) => run(work, 'tar', ['-xOf', archive, 'package/' + file]);

function checkContents(archive) {
  const files = run(work, 'tar', ['-tzf', archive])
    .trim()
    .split('\n')
    .map((entry) => entry.replace(/^package\/?/, ''))
    .filter(Boolean);
  assert.deepEqual(new Set(files.filter((file) => !/^build\/?$/.test(file))), new Set(packedFiles));
  // The source map names every bundled file. Each bundled package needs a notice.
  const { sources } = JSON.parse(packedFile(archive, 'build/main.js.map'));
  const bundled = new Set(
    sources.flatMap((source) => /.*node_modules\/((?:@[^/]+\/)?[^/]+)\//.exec(source)?.[1] ?? [])
  );
  assert.deepEqual(
    bundled,
    new Set([
      '@peculiar/asn1-csr',
      '@peculiar/asn1-schema',
      '@peculiar/asn1-x509',
      '@peculiar/utils',
      'asn1js',
      'pvtsutils',
      'pvutils',
      'tslib',
    ])
  );
  const notices = packedFile(archive, 'build/NOTICE.txt');
  for (const dependency of bundled) {
    assert.ok(notices.includes(dependency + '\n'), 'Missing notice for ' + dependency);
  }
}

toolingTest(
  'the file allowlist excludes stale build products',
  { skip: !!process.env.PACKED_TARBALL },
  () => {
    writeFileSync(path.join(staging, 'build/obsolete.js'), 'must stay local');
    const [packed] = JSON.parse(
      run(staging, 'npm', ['pack', '--ignore-scripts', '--dry-run', '--json'])
    );
    assert.ok(!packed.files.some((file) => file.path === 'build/obsolete.js'));
  }
);

toolingTest('npm pack includes only production artifacts', () => checkContents(tarball));
toolingTest(
  'Yarn Classic pack rebuilds, removes stale output and matches the npm archive',
  { skip: !!process.env.PACKED_TARBALL },
  () => {
    // Earlier unbundled builds emitted one module for each source file.
    writeFileSync(path.join(staging, 'build/asn1.js'), 'stale');
    const archive = path.join(work, 'yarn.tgz');
    run(staging, 'yarn', ['pack', '--filename', archive]);
    assert.deepEqual(
      readdirSync(path.join(staging, 'build')).sort(),
      packedFiles.flatMap((file) => (file.startsWith('build/') ? file.slice(6) : [])).sort()
    );
    checkContents(archive);
    // The installed consumers use the npm archive. It must equal the Yarn archive.
    for (const file of packedFiles) {
      assert.equal(packedFile(archive, file), packedFile(tarball, file), file);
    }
  }
);

function install(label, extra = []) {
  const dir = path.join(work, label);
  mkdirSync(dir);
  writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: label, private: true }));
  run(dir, 'npm', [
    'install',
    '--omit=dev',
    '--ignore-scripts',
    '--no-fund',
    '--no-audit',
    ...extra,
    tarball,
  ]);
  const requireFromConsumer = createRequire(path.join(dir, 'package.json'));
  assert.equal(
    requireFromConsumer.resolve(name),
    path.join(dir, 'node_modules', name, 'build/main.js')
  );
  const lock = JSON.parse(read(path.join(dir, 'package-lock.json')));
  assert.ok(!Object.keys(lock.packages).some((key) => key.endsWith('/node-forge')));
  // A consumer must not need a particular hoisting layout or any external ASN.1 modules.
  const manifest = JSON.parse(read(path.join(dir, 'node_modules', name, 'package.json')));
  assert.deepEqual(manifest.dependencies ?? {}, {});
  if (label === 'mixed') {
    const schemas = Object.entries(lock.packages).filter(([key]) =>
      key.endsWith('/@peculiar/asn1-schema')
    );
    assert.equal(lock.packages['node_modules/@peculiar/asn1-schema'].version, '2.10.0');
    process.stdout.write(
      JSON.stringify({
        node: process.version,
        npm: run(dir, 'npm', ['--version']).trim(),
        schemas: schemas.map(([key, value]) => [key, value.version]),
      }) + '\n'
    );
  }
  const esm = path.join(dir, 'consumer.mjs');
  writeFileSync(esm, "export * from '@expo/code-signing-certificates';");
  const loadedBefore = new Set(Object.keys(requireFromConsumer.cache));
  const api = requireFromConsumer(name);
  const loaded = Object.keys(requireFromConsumer.cache).filter((file) => !loadedBefore.has(file));
  assert.deepEqual(
    loaded.filter((file) => !inside(dir, file)),
    [],
    'The package loaded a module from outside the consumer'
  );
  return { dir, api, esm: pathToFileURL(esm).href };
}

// Lists the modules a packed file refers to that are neither Node built-ins nor
// files of the package itself.
function foreignReferences(packageDir, file, text = read(path.join(packageDir, file))) {
  const typescript = createRequire(import.meta.url)('typescript');
  const { importedFiles, referencedFiles, typeReferenceDirectives } = typescript.preProcessFile(
    text,
    true,
    true
  );
  const packed = (specifier) =>
    /^\.\.?\//.test(specifier) &&
    ['', '.d.ts', '.js'].some((extension) => {
      const target = path.resolve(packageDir, path.dirname(file), specifier + extension);
      return (
        inside(packageDir, target) &&
        readdirSync(path.dirname(target)).includes(path.basename(target))
      );
    });
  return [
    ...[...importedFiles, ...referencedFiles]
      .map((reference) => reference.fileName)
      .filter((specifier) => !isBuiltin(specifier) && !packed(specifier)),
    ...typeReferenceDirectives
      .map((reference) => reference.fileName)
      .filter((types) => types !== 'node'),
  ];
}

toolingTest(
  'the packed declarations and bundle refer only to package files and Node built-ins',
  () => {
    const packageDir = path.join(work, 'archive/package');
    mkdirSync(path.dirname(packageDir));
    run(work, 'tar', ['-xzf', tarball, '-C', path.dirname(packageDir)]);
    const files = readdirSync(path.join(packageDir, 'build'))
      .filter((file) => /\.(d\.ts|js)$/.test(file))
      .map((file) => 'build/' + file);
    assert.deepEqual(files.sort(), ['build/main.d.ts', 'build/main.js', 'build/x509.d.ts']);
    for (const file of files) assert.deepEqual(foreignReferences(packageDir, file), [], file);
    // Confirm that the scan reads the import forms these files use.
    const bundle = read(path.join(packageDir, 'build/main.js'));
    assert.match(bundle, /require\("node:crypto"\)/);
    assert.deepEqual(
      foreignReferences(packageDir, 'build/main.js', bundle + '\nrequire("asn1js");'),
      ['asn1js']
    );
    assert.deepEqual(
      foreignReferences(
        packageDir,
        'build/x509.d.ts',
        `/// <reference types="jest" />
        import type { Certificate } from '@peculiar/asn1-x509';
        export * from './asn1';
        export declare const parsed: Certificate;`
      ),
      ['@peculiar/asn1-x509', './asn1', 'jest']
    );
  }
);

const der = (pem) => Buffer.from(pem.replace(/-----[^\n]+-----|\s/g, ''), 'base64');
const workflows = {
  'historical certificate import and signing'(api) {
    const original = fixture('valid-certificate.pem');
    const cert = api.convertCertificatePEMToCertificate(original);
    assert.deepEqual(der(api.convertCertificateToCertificatePEM(cert)), der(original));
    const key = api.convertPrivateKeyPEMToPrivateKey(fixture('test-private-key.pem'));
    const message = Buffer.from('test manifest');
    const signature = api.signBufferRSASHA256AndVerify(key, cert, message);
    assert.ok(
      verify(
        'sha256',
        message,
        new X509Certificate(original).publicKey,
        Buffer.from(signature, 'base64')
      )
    );
  },
  'historical CSR import'(api) {
    const original = fixture('historical-csr.pem');
    assert.deepEqual(der(api.convertCSRToCSRPEM(api.convertCSRPEMToCSR(original))), der(original));
  },
  'certificate generation and validation'(api) {
    const keys = api.generateKeyPair();
    const issuer = api.generateSelfSignedCodeSigningCertificate({
      keyPair: keys,
      commonName: 'Issuer',
      validityNotBefore: new Date('2020-01-01Z'),
      validityNotAfter: new Date('2100-01-01Z'),
    });
    const pem = api.convertCertificateToCertificatePEM(issuer);
    assert.ok(new X509Certificate(pem).verify(keys.publicKey));
    api.validateSelfSignedCertificate(api.convertCertificatePEMToCertificate(pem), keys);
  },
  'fresh CSR and issuance'(api) {
    const keys = api.generateKeyPair();
    const commonName = 'Requester 東京 🚀';
    const request = api.convertCSRToCSRPEM(api.generateCSR(keys, commonName));
    const projectId = '12345678-1234-4abc-8def-123456789abc';
    const scope = '@example/'.padEnd(255, 'a');
    const issuer = api.convertCertificatePEMToCertificate(fixture('valid-certificate.pem'));
    const key = api.convertPrivateKeyPEMToPrivateKey(fixture('test-private-key.pem'));
    const issued = api.generateDevelopmentCertificateFromCSR(
      key,
      issuer,
      api.convertCSRPEMToCSR(request),
      projectId,
      scope
    );
    const native = new X509Certificate(api.convertCertificateToCertificatePEM(issued));
    assert.ok(native.verify(issuer.publicKey));
    assert.ok(native.publicKey.equals(keys.publicKey));
    assert.equal(native.subject, 'CN=' + commonName);
    // 36-byte project ID, separator and 255-byte scope in a DER OCTET STRING.
    const payload = Buffer.from(projectId + ',' + scope);
    assert.ok(native.raw.includes(Buffer.concat([Buffer.from([0x04, 0x82, 0x01, 0x24]), payload])));
  },
  'exports, key PEM conversion and class construction'(api) {
    // Node adds these names to the ES module view of a CommonJS package.
    const names = Object.keys(api).filter((key) => !['default', 'module.exports'].includes(key));
    assert.deepEqual(names.sort(), publicAPI);
    assert.equal(
      api.expoProjectInformationOID,
      '1.2.840.113556.1.8000.2554.43437.254.128.102.157.7894389.20439.2.1'
    );
    const keys = api.generateKeyPair();
    const pems = api.convertKeyPairToPEM(keys);
    assert.match(pems.privateKeyPEM, /^-----BEGIN RSA PRIVATE KEY-----\n/);
    assert.match(pems.publicKeyPEM, /^-----BEGIN PUBLIC KEY-----\n/);
    const converted = api.convertKeyPairPEMToKeyPair(pems);
    assert.ok(converted.privateKey.equals(keys.privateKey));
    assert.ok(converted.publicKey.equals(keys.publicKey));
    assert.ok(api.convertPublicKeyPEMToPublicKey(pems.publicKeyPEM).equals(keys.publicKey));
    const pem = fixture('valid-certificate.pem');
    for (const input of [pem, der(pem)]) {
      const certificate = new api.CodeSigningCertificate(input);
      assert.ok(certificate.publicKey.equals(new X509Certificate(pem).publicKey));
      assert.deepEqual(certificate.validity, {
        notBefore: new Date('2020-01-01Z'),
        notAfter: new Date('2040-01-01Z'),
      });
      assert.deepEqual(der(api.convertCertificateToCertificatePEM(certificate)), der(pem));
    }
  },
  'issuance from historical digest and RSA-PSS CSRs'(api) {
    const issuer = api.convertCertificatePEMToCertificate(fixture('other-issuer-certificate.pem'));
    const issuerKey = api.convertPrivateKeyPEMToPrivateKey(fixture('other-private-key.pem'));
    const requesterKey = createPublicKey(fixture('test-private-key.pem'));
    // RSA-PSS verification serializes a key through the bundled ASN.1 schema registry.
    for (const kind of ['md5', 'sha1', 'sha384', 'sha512', 'pss', 'pss-mgf384']) {
      const issued = api.generateDevelopmentCertificateFromCSR(
        issuerKey,
        issuer,
        api.convertCSRPEMToCSR(fixture(kind + '-csr.pem')),
        'project',
        '@example/scope'
      );
      const native = new X509Certificate(api.convertCertificateToCertificatePEM(issued));
      assert.ok(native.verify(issuer.publicKey), kind);
      // The MGF1-SHA384 fixture has its own key.
      if (kind !== 'pss-mgf384') assert.ok(native.publicKey.equals(requesterKey), kind);
    }
  },
  'rejections with package diagnostics'(api) {
    const key = api.convertPrivateKeyPEMToPrivateKey(fixture('test-private-key.pem'));
    const keys = { privateKey: key, publicKey: createPublicKey(key) };
    const otherKey = api.convertPrivateKeyPEMToPrivateKey(fixture('other-private-key.pem'));
    const certificate = (kind) =>
      api.convertCertificatePEMToCertificate(fixture(kind + '-certificate.pem'));
    const validate = (kind, pair = keys) =>
      api.validateSelfSignedCertificate(certificate(kind), pair);
    const issue = (file, project = 'project', scope = '@example/scope') =>
      api.generateDevelopmentCertificateFromCSR(
        key,
        certificate('valid'),
        api.convertCSRPEMToCSR(fixture(file)),
        project,
        scope
      );
    const imitation = { publicKey: keys.publicKey, validity: certificate('valid').validity };
    const cases = [
      [() => validate('expired'), 'Certificate validity expired'],
      [() => validate('future'), 'Certificate validity expired'],
      [() => validate('issuer-mismatch'), 'Certificate issuer hash does not match subject hash'],
      [() => validate('absent-ku'), 'X509v3 Key Usage: Digital Signature not present'],
      [() => validate('false-ku'), 'X509v3 Key Usage: Digital Signature not present'],
      [() => validate('absent-eku'), 'X509v3 Extended Key Usage: Code Signing not present'],
      [() => validate('false-eku'), 'X509v3 Extended Key Usage: Code Signing not present'],
      [() => validate('invalid-signature'), 'Certificate signature not valid'],
      [
        () => validate('valid', { privateKey: otherKey, publicKey: createPublicKey(otherKey) }),
        'Certificate pubic key does not match key pair public key',
      ],
      [() => validate('valid', { ...keys, privateKey: otherKey }), 'keyPair key mismatch'],
      [() => validate('valid', generateKeyPairSync('ec', { namedCurve: 'prime256v1' })), 'RSA'],
      [() => api.validateSelfSignedCertificate(imitation, keys), 'package-owned certificate'],
      [
        () => api.signBufferRSASHA256AndVerify(key, imitation, Buffer.alloc(0)),
        'package-owned certificate',
      ],
      [
        () => api.signBufferRSASHA256AndVerify(otherKey, certificate('valid'), Buffer.alloc(0)),
        'Signature generated with private key not valid for certificate',
      ],
      [() => issue('tampered-csr.pem'), 'CSR not self-signed'],
      [() => issue('historical-csr.pem', 'a,b'), 'Invalid project ID'],
      [() => issue('historical-csr.pem', 'project', 'a'.repeat(256)), 'Invalid scope key'],
      [
        () => new api.CodeSigningCertificate(certificateWithInvalidMonth()),
        'Invalid certificate date',
      ],
      [() => api.convertCSRPEMToCSR(csrWithSHA384PSS()), 'Unsupported RSA-PSS signature hash'],
      [() => api.convertCertificatePEMToCertificate(fixture('historical-csr.pem')), 'PEM'],
    ];
    // The certificate fixtures are valid from 2020 to 2040.
    mock.timers.enable({ apis: ['Date'], now: Date.parse('2030-06-15T12:34:56Z') });
    try {
      validate('valid');
      for (const [operation, message] of cases) {
        assert.throws(operation, (error) => {
          assert.ok(error.message.includes(message), error.message);
          return true;
        });
      }
    } finally {
      mock.timers.reset();
    }
  },
};

const publicAPI = [
  'CodeSigningCertificate',
  'convertCSRPEMToCSR',
  'convertCSRToCSRPEM',
  'convertCertificatePEMToCertificate',
  'convertCertificateToCertificatePEM',
  'convertKeyPairPEMToKeyPair',
  'convertKeyPairToPEM',
  'convertPrivateKeyPEMToPrivateKey',
  'convertPublicKeyPEMToPublicKey',
  'expoProjectInformationOID',
  'generateCSR',
  'generateDevelopmentCertificateFromCSR',
  'generateKeyPair',
  'generateSelfSignedCodeSigningCertificate',
  'signBufferRSASHA256AndVerify',
  'validateSelfSignedCertificate',
];

// Writes month 13 into notBefore and signs the certificate again. Some Node 22 builds
// report a finite date for such a time, so each supported runtime must reject it.
function certificateWithInvalidMonth() {
  const bytes = der(fixture('valid-certificate.pem'));
  const offset = bytes.indexOf('200101000000Z');
  assert.ok(offset > 0);
  bytes.write('201301000000Z', offset, 'ascii');
  // The outer SEQUENCE and the signed content each have a four-byte header.
  assert.deepEqual([bytes[0], bytes[1], bytes[4], bytes[5]], [0x30, 0x82, 0x30, 0x82]);
  const signed = bytes.subarray(4, 8 + bytes.readUInt16BE(6));
  const key = createPrivateKey(fixture('test-private-key.pem'));
  const signature = sign('sha256', signed, key);
  signature.copy(bytes, bytes.length - signature.length);
  assert.ok(new X509Certificate(bytes).verify(createPublicKey(key)));
  return bytes;
}

// Declares SHA-384 as the RSA-PSS message digest. Both identifiers have the same length.
function csrWithSHA384PSS() {
  const bytes = der(fixture('pss-csr.pem'));
  const algorithm = bytes.indexOf(Buffer.from('2a864886f70d01010a', 'hex'));
  const digest = bytes.indexOf(Buffer.from('608648016503040201', 'hex'), algorithm);
  assert.ok(algorithm > 0 && digest > algorithm);
  bytes[digest + 8] = 2;
  return `-----BEGIN CERTIFICATE REQUEST-----\n${bytes.toString('base64')}\n-----END CERTIFICATE REQUEST-----`;
}

function copyPackage(dir) {
  const second = path.join(dir, 'second/node_modules', name);
  cpSync(path.join(dir, 'node_modules', name), second, { recursive: true });
  return second;
}

for (const [label, options] of [
  ['clean', []],
  ['nested', ['--install-strategy=nested']],
  ['mixed', ['@peculiar/asn1-schema@2.10.0']],
]) {
  let consumer;
  for (const format of ['CommonJS', 'ESM']) {
    for (const [operation, exercise] of Object.entries(workflows)) {
      consumerTest([label, format, operation].join(' / '), async () => {
        consumer ??= install(label, options);
        const api = format === 'CommonJS' ? consumer.api : await import(consumer.esm);
        exercise(api);
      });
    }
  }
  if (label === 'mixed') {
    consumerTest('mixed / the host ASN.1 schema works before and after package use', () => {
      consumer ??= install(label, options);
      const requireFromConsumer = createRequire(path.join(consumer.dir, 'package.json'));
      const location = requireFromConsumer.resolve('@peculiar/asn1-schema');
      assert.ok(inside(path.join(consumer.dir, 'node_modules/@peculiar/asn1-schema'), location));
      const host = requireFromConsumer('@peculiar/asn1-schema');
      // Apply the decorators as compiled TypeScript does: properties first, then the class.
      class Sample {
        constructor(values = {}) {
          Object.assign(this, values);
        }
      }
      host.AsnProp({ type: host.AsnPropTypes.Integer })(Sample.prototype, 'count');
      host.AsnProp({ type: host.AsnPropTypes.Utf8String })(Sample.prototype, 'label');
      host.AsnType({ type: host.AsnTypeTypes.Sequence })(Sample);
      const roundtrip = () => {
        const bytes = Buffer.from(
          host.AsnSerializer.serialize(new Sample({ count: 7, label: '東京' }))
        );
        assert.deepEqual(bytes, Buffer.from('300b0201070c06e69db1e4baac', 'hex'));
        const parsed = host.AsnParser.parse(bytes, Sample);
        assert.deepEqual([parsed.count, parsed.label], [7, '東京']);
      };
      roundtrip();
      workflows['fresh CSR and issuance'](consumer.api);
      workflows['issuance from historical digest and RSA-PSS CSRs'](consumer.api);
      roundtrip();
    });
  }
}

// TypeScript treats the classes of two package copies as different types. At runtime,
// each copy accepts the other's certificates and CSRs and imports their encodings.
consumerTest('copies / each installed copy accepts objects from the other', () => {
  const { dir, api } = install('copies');
  copyPackage(dir);
  const second = createRequire(path.join(dir, 'second/package.json'))(name);
  assert.notEqual(second.CodeSigningCertificate, api.CodeSigningCertificate);
  for (const [source, receiver] of [
    [api, second],
    [second, api],
  ]) {
    const keys = source.generateKeyPair();
    const certificate = source.generateSelfSignedCodeSigningCertificate({
      keyPair: keys,
      commonName: 'Second copy issuer',
      validityNotBefore: new Date('2020-01-01Z'),
      validityNotAfter: new Date('2100-01-01Z'),
    });
    const csr = source.generateCSR(keys, 'Second copy requester');
    assert.equal(
      receiver.convertCertificateToCertificatePEM(certificate),
      source.convertCertificateToCertificatePEM(certificate)
    );
    assert.equal(receiver.convertCSRToCSRPEM(csr), source.convertCSRToCSRPEM(csr));
    receiver.validateSelfSignedCertificate(certificate, keys);
    const message = Buffer.from('second copy');
    assert.equal(
      receiver.signBufferRSASHA256AndVerify(keys.privateKey, certificate, message),
      source.signBufferRSASHA256AndVerify(keys.privateKey, certificate, message)
    );
    const issued = receiver.generateDevelopmentCertificateFromCSR(
      keys.privateKey,
      certificate,
      csr,
      'project',
      '@example/scope'
    );
    const pem = receiver.convertCertificateToCertificatePEM(issued);
    assert.equal(source.convertCertificateToCertificatePEM(issued), pem);
    const native = new X509Certificate(pem);
    assert.ok(native.verify(keys.publicKey));
    assert.equal(native.subject, 'CN=Second copy requester');
  }
});

const tsx = path.join(root, 'node_modules/.bin/tsx');
const runScript = (cwd, script) => run(cwd, tsx, [path.join(root, 'scripts', script)]);
const certificateText = (cwd, file) =>
  run(cwd, 'openssl', ['x509', '-in', file, '-noout', '-text']);
// OpenSSL prints the two critical usage extensions of a code-signing certificate like this.
const codeSigningUsages =
  /X509v3 Key Usage: critical\s+Digital Signature\s+X509v3 Extended Key Usage: critical\s+Code Signing\s/;

toolingTest('openssl verifies packed CSRs and issued leaves with the example CA chain', () => {
  const { dir, api } = install('interop');
  // The second name needs UTF8String. The first fits PrintableString.
  const requests = [
    ['request.pem', 'leaf.pem', 'External verifier'],
    ['unicode-request.pem', 'unicode-leaf.pem', 'Requester 東京 🚀'],
  ].map(([requestFile, leafFile, commonName]) => {
    const csr = api.convertCSRToCSRPEM(api.generateCSR(api.generateKeyPair(), commonName));
    writeFileSync(path.join(dir, requestFile), csr);
    const result = spawnSync('openssl', ['req', '-in', requestFile, '-verify', '-noout'], {
      cwd: dir,
      encoding: 'utf8',
    });
    assert.equal(result.status, 0, result.stderr);
    assert.match(result.stdout + result.stderr, /verify OK|verify success|signature verify ok/i);
    return { csr, leafFile, commonName };
  });
  mkdirSync(path.join(dir, 'keys'));
  runScript(dir, 'generateExampleCertificates.ts');
  const intermediate = api.convertCertificatePEMToCertificate(
    read(path.join(dir, 'keys/expo-go-certificate.pem'))
  );
  const key = api.convertPrivateKeyPEMToPrivateKey(
    read(path.join(dir, 'keys/expo-go-private-key.pem'))
  );
  for (const { csr, leafFile, commonName } of requests) {
    const issued = api.generateDevelopmentCertificateFromCSR(
      key,
      intermediate,
      api.convertCSRPEMToCSR(csr),
      'app',
      'scope'
    );
    const pem = api.convertCertificateToCertificatePEM(issued);
    writeFileSync(path.join(dir, leafFile), pem);
    assert.equal(new X509Certificate(pem).subject, 'CN=' + commonName);
  }
  const args = [
    'verify',
    '-attime',
    String(Math.floor(intermediate.validity.notBefore.getTime() / 1000) + 60),
    '-CAfile',
    'keys/expo-root-certificate.pem',
  ];
  for (const leaf of ['keys/development-certificate.pem', 'leaf.pem', 'unicode-leaf.pem']) {
    assert.match(
      run(dir, 'openssl', [...args, '-untrusted', 'keys/expo-go-certificate.pem', leaf]),
      /: OK/
    );
    assert.match(certificateText(dir, leaf), codeSigningUsages);
  }
  const missing = spawnSync('openssl', [...args, 'leaf.pem'], { cwd: dir, encoding: 'utf8' });
  assert.ifError(missing.error);
  assert.equal(missing.signal, null);
  if (!run(dir, 'openssl', ['version']).startsWith('LibreSSL')) assert.notEqual(missing.status, 0);
  assert.match(
    missing.stdout + missing.stderr,
    /unable to get local issuer certificate|unable to verify the first certificate/i
  );
});

toolingTest('the manifest scripts reproduce and verify the historical signature', () => {
  const signature = runScript(work, 'signManifestForTesting.ts').trim();
  const check = read(path.join(root, 'scripts/sanityCheckSignature.ts'));
  assert.ok(signature.length > 0 && check.includes(signature));
  assert.match(runScript(work, 'sanityCheckSignature.ts'), /Signature valid!/);
});

// The script tests below compare script output with one installed copy of the package.
let scriptConsumer;
const scriptAPI = () => (scriptConsumer ??= install('scripts')).api;
// The scripts read the clock twice, so the encoded end can be one second late.
function assertYearsOfValidity({ notBefore, notAfter }, years) {
  const expected = new Date(notBefore);
  expected.setFullYear(expected.getFullYear() + years);
  const difference = notAfter.getTime() - expected.getTime();
  assert.ok(difference === 0 || difference === 1000, String(difference));
}

toolingTest('the self-signed example script writes a certificate that its keys validate', () => {
  const api = scriptAPI();
  const dir = path.join(work, 'self-signed');
  mkdirSync(path.join(dir, 'keys'), { recursive: true });
  runScript(dir, 'generateExampleSelfSignedCertificate.ts');
  const pem = read(path.join(dir, 'keys/test-certificate.pem'));
  const certificate = api.convertCertificatePEMToCertificate(pem);
  api.validateSelfSignedCertificate(
    certificate,
    api.convertKeyPairPEMToKeyPair({
      privateKeyPEM: read(path.join(dir, 'keys/test-private-key.pem')),
      publicKeyPEM: read(path.join(dir, 'keys/test-public-key.pem')),
    })
  );
  assertYearsOfValidity(certificate.validity, 100);
  const native = new X509Certificate(pem);
  assert.equal(native.subject, 'CN=test');
  assert.equal(native.issuer, native.subject);
  assert.ok(native.verify(native.publicKey));
  assert.match(certificateText(dir, 'keys/test-certificate.pem'), codeSigningUsages);
});

toolingTest('the Expo Go intermediate script issues a usable CA below an existing root', () => {
  const api = scriptAPI();
  const dir = path.join(work, 'intermediate');
  mkdirSync(path.join(dir, 'keys'), { recursive: true });
  // The script reads the root key and certificate that this script writes.
  runScript(dir, 'generateExampleCertificates.ts');
  const file = (suffix) => read(path.join(dir, 'keys/expo-go-' + suffix + '.pem'));
  const previous = file('certificate');
  runScript(dir, 'generateExpoGoIntermediateCertificate.ts');
  const pem = file('certificate');
  assert.notEqual(pem, previous);
  const certificate = api.convertCertificatePEMToCertificate(pem);
  const key = api.convertPrivateKeyPEMToPrivateKey(file('private-key'));
  const root = new X509Certificate(read(path.join(dir, 'keys/expo-root-certificate.pem')));
  const native = new X509Certificate(pem);
  assert.ok(native.verify(root.publicKey));
  assert.equal(native.issuer, root.subject);
  assert.match(native.subject, /^CN=Expo Go Certificate$/m);
  assert.ok(native.checkPrivateKey(key));
  assert.ok(api.convertPublicKeyPEMToPublicKey(file('public-key')).equals(native.publicKey));
  assertYearsOfValidity(certificate.validity, 2);
  const text = certificateText(dir, 'keys/expo-go-certificate.pem');
  assert.match(text, /X509v3 Basic Constraints: critical\s+CA:TRUE, pathlen:0\s/);
  assert.match(
    text,
    /X509v3 Key Usage: critical\s+Digital Signature, Certificate Sign, CRL Sign\s/
  );
  assert.match(text, /X509v3 Extended Key Usage: critical\s+Code Signing\s/);
  // Issue a development certificate from the new intermediate and verify the chain.
  const keys = api.generateKeyPair();
  const issued = api.generateDevelopmentCertificateFromCSR(
    key,
    certificate,
    api.generateCSR(keys, 'Intermediate script leaf'),
    'app',
    'scope'
  );
  writeFileSync(path.join(dir, 'leaf.pem'), api.convertCertificateToCertificatePEM(issued));
  const verifyArguments = [
    'verify',
    '-attime',
    String(Math.floor(certificate.validity.notBefore.getTime() / 1000) + 60),
    '-CAfile',
    'keys/expo-root-certificate.pem',
  ];
  assert.match(run(dir, 'openssl', [...verifyArguments, 'keys/expo-go-certificate.pem']), /: OK/);
  assert.match(
    run(dir, 'openssl', [
      ...verifyArguments,
      '-untrusted',
      'keys/expo-go-certificate.pem',
      'leaf.pem',
    ]),
    /: OK/
  );
});

const typescriptConsumer = `
  import * as a from '@expo/code-signing-certificates';
  import * as b from './second/index';
  const pair = b.generateKeyPair();
  const csr = b.generateCSR(pair, 'Typed');
  const cert = b.generateSelfSignedCodeSigningCertificate({
    keyPair: pair,
    commonName: 'Typed',
    validityNotBefore: new Date(0),
    validityNotAfter: new Date(),
  });
`;

const directExchange = `${typescriptConsumer}
  a.convertCSRToCSRPEM(csr);
  a.convertCertificateToCertificatePEM(cert);
`;

// Each TypeScript consumer installs its own Node types. The first uses the types for the
// minimum supported Node line.
const nodeTypes = (major) => ['@types/node@' + major];

function compile(dir, source) {
  writeFileSync(path.join(dir, 'consumer.ts'), source);
  const compilerFiles = path.dirname(createRequire(import.meta.url).resolve('typescript'));
  for (const module of ['nodenext', 'commonjs']) {
    const result = spawnSync(
      path.join(root, 'node_modules/.bin/tsc'),
      [
        '--ignoreConfig',
        '--strict',
        '--target',
        'es2022',
        '--module',
        module,
        '--types',
        'node',
        '--listFiles',
        'consumer.ts',
      ],
      { cwd: dir, encoding: 'utf8' }
    );
    assert.equal(result.status, 0, result.stdout + result.stderr);
    // The compiler exits successfully when an ancestor directory supplies a missing
    // module. Require every input to come from the consumer or the compiler itself.
    const inputs = result.stdout
      .split('\n')
      .filter(Boolean)
      .map((file) => path.resolve(dir, file));
    assert.ok(inputs.includes(path.join(dir, 'consumer.ts')), result.stdout);
    assert.deepEqual(
      inputs.filter((file) => !inside(dir, file) && !inside(compilerFiles, file)),
      [],
      'The compiler read files from outside the consumer'
    );
  }
}

toolingTest('a TypeScript consumer can use the emitted declarations', () => {
  compile(
    install('single-types', nodeTypes(20)).dir,
    directExchange.replace('./second/index', name)
  );
});

toolingTest('the consumer check rejects a declaration that needs a repository dependency', () => {
  const { dir } = install('leaked-types', nodeTypes(20));
  const declarations = path.join(dir, 'node_modules', name, 'build/x509.d.ts');
  writeFileSync(
    declarations,
    "import type { Certificate } from '@peculiar/asn1-x509';\n" +
      'export declare const parsed: Certificate;\n' +
      read(declarations)
  );
  assert.throws(
    () => compile(dir, directExchange.replace('./second/index', name)),
    /outside the consumer[^]*@peculiar\/asn1-x509/
  );
});

toolingTest('declaration-only modules are private in TypeScript and Node', () => {
  const { dir } = install('private-subpaths', nodeTypes(24));
  compile(
    dir,
    `
    // @ts-expect-error Internal declarations have no public runtime module.
    import { parseCertificate } from '${name}/build/x509';
    void parseCertificate;
  `
  );
  const resolve = createRequire(path.join(dir, 'package.json')).resolve;
  assert.throws(() => resolve(name + '/build/x509'), { code: 'ERR_PACKAGE_PATH_NOT_EXPORTED' });
  assert.equal(
    resolve(name + '/package.json'),
    path.join(dir, 'node_modules', name, 'package.json')
  );
});

function installDistinctIdentities(label) {
  const { dir } = install(label, nodeTypes(24));
  const second = copyPackage(dir);
  // Give identical declarations a distinct package identity so TypeScript cannot unify them.
  const manifest = JSON.parse(read(path.join(second, 'package.json')));
  manifest.version = '0.1.0-test.999';
  writeFileSync(path.join(second, 'package.json'), JSON.stringify(manifest));
  writeFileSync(path.join(dir, 'second/index.ts'), `export * from '${name}';`);
  return dir;
}

toolingTest('distinct package identities exchange certificates and CSRs through PEM', () => {
  const dir = installDistinctIdentities('pem-types');
  compile(
    dir,
    `${typescriptConsumer}
    import assert from 'node:assert/strict';
    assert.notEqual(a.CodeSigningCertificate, b.CodeSigningCertificate);
    const csrPEM = b.convertCSRToCSRPEM(csr);
    const certPEM = b.convertCertificateToCertificatePEM(cert);
    const received = a.convertCertificatePEMToCertificate(certPEM);
    assert.equal(a.convertCertificateToCertificatePEM(received), certPEM);
    assert.equal(a.convertCSRToCSRPEM(a.convertCSRPEMToCSR(csrPEM)), csrPEM);
  `
  );
  run(dir, process.execPath, ['consumer.js']);
});

// Direct object assignment across versions is outside the public TypeScript contract.
// Keep an opt-in probe for evaluating future declaration changes.
if (process.env.CHECK_CROSS_VERSION_TYPES === '1') {
  toolingTest(
    'synthetic distinct package identities permit typed certificate and CSR exchange',
    () => {
      compile(installDistinctIdentities('types'), directExchange);
    }
  );
}

toolingTest('example fixtures distinguish a valid chain from each named failure', () => {
  const dir = path.join(work, 'generated-test-data');
  mkdirSync(path.join(dir, 'privatekeys'), { recursive: true });
  const output = runScript(work, 'generateCertificatesForTests.ts');
  const generated = (file) => read(path.join(dir, file));
  const certificateFiles = readdirSync(dir).filter((file) => file.endsWith('.pem'));
  const keyFiles = readdirSync(path.join(dir, 'privatekeys'));
  assert.equal(certificateFiles.length, 18);
  assert.equal(keyFiles.length, 16);
  for (const file of keyFiles) {
    const certificate = new X509Certificate(generated(file.replace('-privateKey', '')));
    assert.ok(certificate.checkPrivateKey(createPrivateKey(generated('privatekeys/' + file))));
  }

  // Each self-signed fixture fails validation for the reason in its name.
  const api = scriptAPI();
  const validate = (file, keys) => {
    const privateKey = api.convertPrivateKeyPEMToPrivateKey(
      generated(`privatekeys/${keys}-privateKey.pem`)
    );
    api.validateSelfSignedCertificate(api.convertCertificatePEMToCertificate(generated(file)), {
      privateKey,
      publicKey: createPublicKey(privateKey),
    });
  };
  validate('test.pem', 'test');
  for (const [file, keys, message] of [
    ['validityExpired.pem', 'validityExpired', 'Certificate validity expired'],
    ['noKeyUsage.pem', 'noKeyUsage', 'X509v3 Key Usage: Digital Signature not present'],
    [
      'noCodeSigningExtendedUsage.pem',
      'noCodeSigningExtendedUsage',
      'X509v3 Extended Key Usage: Code Signing not present',
    ],
    ['signatureInvalid.pem', 'test', 'Certificate signature not valid'],
  ]) {
    assert.throws(() => validate(file, keys), { message }, file);
  }

  // The printed signatures cover the manifests in the script and verify with the named keys.
  const script = read(path.join(root, 'scripts/generateCertificatesForTests.ts'));
  const manifest = (constant) =>
    Buffer.from(new RegExp(`const ${constant} =\\s+'([^']+)';`).exec(script)[1]);
  const printed = (label) =>
    Buffer.from(
      new RegExp(`^${label} = "sig=\\\\"([A-Za-z0-9+/]+=*)\\\\""$`, 'm').exec(output)[1],
      'base64'
    );
  const publicKey = (file) => new X509Certificate(generated(file)).publicKey;
  const body = manifest('testNewManifestBody');
  const otherProjectBody = manifest('testNewManifestBodyIncorrectProjectId');
  assert.notDeepEqual(body, otherProjectBody);
  const otherProjectSignature = printed(
    'testNewManifestBodyValidChainLeafSignatureIncorrectProjectId'
  );
  for (const [signature, message, file, valid] of [
    [printed('testNewManifestBodySignature'), body, 'test.pem', true],
    [printed('testNewManifestBodyValidChainLeafSignature'), body, 'chainLeaf.pem', true],
    [otherProjectSignature, otherProjectBody, 'chainLeaf.pem', true],
    [otherProjectSignature, body, 'chainLeaf.pem', false],
    [printed('testNewManifestBodySignature'), body, 'chainLeaf.pem', false],
  ]) {
    assert.equal(verify('sha256', message, publicKey(file), signature), valid);
  }

  // Short-form DER OCTET STRING with the Expo project information.
  const hasProject = (file, scope) => {
    const payload = Buffer.from('285dc9ca-a25d-4f60-93be-36dc312266d7,' + scope);
    return new X509Certificate(generated(file)).raw.includes(
      Buffer.concat([Buffer.from([0x04, payload.length]), payload])
    );
  };
  assert.ok(hasProject('chainLeaf.pem', '@test/app'));
  assert.ok(!hasProject('chainIntermediate.pem', '@test/app'));
  assert.ok(hasProject('chainExpoProjectInformationViolationIntermediate.pem', '@fake/other'));
  assert.ok(hasProject('chainExpoProjectInformationViolationLeaf.pem', '@test/app'));
  assert.ok(!hasProject('chainExpoProjectInformationViolationLeaf.pem', '@fake/other'));

  const libreSSL = run(dir, 'openssl', ['version']).startsWith('LibreSSL');
  const check = (prefix, valid, leaf = prefix + 'Leaf.pem') => {
    const result = spawnSync(
      'openssl',
      [
        'verify',
        ...(libreSSL ? ['-x509_strict'] : []),
        '-CAfile',
        prefix + 'Root.pem',
        '-untrusted',
        prefix + 'Intermediate.pem',
        leaf,
      ],
      { cwd: dir, encoding: 'utf8' }
    );
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    // Some LibreSSL versions exit successfully and print OK after a validation diagnostic.
    if (valid) assert.equal(result.status, 0, result.stderr);
    else if (!libreSSL) assert.notEqual(result.status, 0, result.stdout);
    return result.stdout + result.stderr;
  };
  assert.match(check('chain', true), /^chainLeaf\.pem: OK\s*$/);
  // OpenSSL does not read the project information, so this chain verifies. Only a client
  // that compares the two project values rejects it.
  assert.match(
    check('chainExpoProjectInformationViolation', true),
    /^chainExpoProjectInformationViolationLeaf\.pem: OK\s*$/
  );
  assert.match(
    check('chain', false, 'invalidSignatureChainLeaf.pem'),
    /certificate signature failure/i
  );
  assert.match(check('chainNotCA', false), /invalid CA certificate/i);
  // LibreSSL 3.3.6 does not enforce the trust anchor's path length even in strict mode.
  // Check the constraint and the presence of an intermediate directly on both platforms.
  const rootProfile = run(dir, 'openssl', [
    'x509',
    '-in',
    'chainPathLenViolationRoot.pem',
    '-noout',
    '-text',
  ]);
  assert.match(rootProfile, /CA:TRUE, pathlen:0/);
  const cert = (part) =>
    new X509Certificate(read(path.join(dir, 'chainPathLenViolation' + part + '.pem')));
  const intermediate = cert('Intermediate');
  assert.ok(intermediate.ca && intermediate.verify(cert('Root').publicKey));
  assert.ok(cert('Leaf').verify(intermediate.publicKey));
  if (!libreSSL)
    assert.match(check('chainPathLenViolation', false), /path length constraint exceeded/i);
});
