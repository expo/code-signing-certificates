import { AsnParser } from '@peculiar/asn1-schema';
import { Certificate, ExtendedKeyUsage, KeyUsage, KeyUsageFlags } from '@peculiar/asn1-x509';
import { fromBER, ObjectIdentifier, Sequence } from 'asn1js';
import {
  constants,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  sign,
  verify,
  X509Certificate,
} from 'crypto';
import { readFileSync } from 'fs';
import path from 'path';

import {
  convertCertificatePEMToCertificate,
  convertCertificateToCertificatePEM,
  convertCSRPEMToCSR,
  convertCSRToCSRPEM,
  convertKeyPairPEMToKeyPair,
  convertKeyPairToPEM,
  convertPrivateKeyPEMToPrivateKey,
  convertPublicKeyPEMToPublicKey,
  expoProjectInformationOID,
  generateCSR,
  generateDevelopmentCertificateFromCSR,
  generateKeyPair,
  generateSelfSignedCodeSigningCertificate,
  signBufferRSASHA256AndVerify,
  validateSelfSignedCertificate,
} from '../main';

const fixture = (name: string) => readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
const privateKeyPEM = fixture('test-private-key.pem');
const publicKeyPEM = createPublicKey(privateKeyPEM)
  .export({ type: 'spki', format: 'pem' })
  .toString();
const keyPair = convertKeyPairPEMToKeyPair({ privateKeyPEM, publicKeyPEM });
const otherPrivateKeyPEM = fixture('other-private-key.pem');
const otherKeyPair = convertKeyPairPEMToKeyPair({
  privateKeyPEM: otherPrivateKeyPEM,
  publicKeyPEM: createPublicKey(otherPrivateKeyPEM)
    .export({ type: 'spki', format: 'pem' })
    .toString(),
});
const der = (pem: string) => Buffer.from(pem.replace(/-----[^\n]+-----|\s/g, ''), 'base64');
const spki = (pem: string) => createPublicKey(pem).export({ type: 'spki', format: 'der' });
const certificateFixture = (name = 'valid') =>
  convertCertificatePEMToCertificate(fixture(`${name}-certificate.pem`));
const roundtripCertificate = (certificate: ReturnType<typeof certificateFixture>) =>
  convertCertificatePEMToCertificate(convertCertificateToCertificatePEM(certificate));

beforeEach(() => {
  jest.useFakeTimers({ now: new Date('2030-06-15T12:34:56Z') });
});
afterEach(() => jest.useRealTimers());

describe('RSA keys and PEM boundaries', () => {
  it('generates RSA-2048 with exponent 65537 and matching public/private components', () => {
    const pem = convertKeyPairToPEM(generateKeyPair());
    const privateKey = createPrivateKey(pem.privateKeyPEM);
    const publicKey = createPublicKey(pem.publicKeyPEM);
    expect(publicKey.asymmetricKeyType).toBe('rsa');
    expect(publicKey.asymmetricKeyDetails).toMatchObject({
      modulusLength: 2048,
      publicExponent: 65537n,
    });
    expect(spki(pem.privateKeyPEM)).toEqual(spki(pem.publicKeyPEM));
    expect(
      verify(
        'sha256',
        Buffer.from('key proof'),
        publicKey,
        sign('sha256', Buffer.from('key proof'), privateKey)
      )
    ).toBe(true);
  });

  it('exports PKCS#1 private and SPKI public PEM and preserves key material', () => {
    const pem = convertKeyPairToPEM(keyPair);
    expect(pem.privateKeyPEM).toMatch(/^-----BEGIN RSA PRIVATE KEY-----/);
    expect(pem.publicKeyPEM).toMatch(/^-----BEGIN PUBLIC KEY-----/);
    expect(spki(pem.privateKeyPEM)).toEqual(spki(privateKeyPEM));
    expect(spki(pem.publicKeyPEM)).toEqual(spki(publicKeyPEM));
  });

  test.each(['pkcs1', 'pkcs8'] as const)('accepts %s private PEM', (type) => {
    const pem = createPrivateKey(privateKeyPEM).export({ type, format: 'pem' }).toString();
    const result = convertKeyPairToPEM({
      ...keyPair,
      privateKey: convertPrivateKeyPEMToPrivateKey(pem),
    });
    expect(spki(result.privateKeyPEM)).toEqual(spki(privateKeyPEM));
  });

  test.each(['spki', 'pkcs1'] as const)('accepts %s public PEM', (type) => {
    const pem = createPublicKey(privateKeyPEM).export({ type, format: 'pem' }).toString();
    const result = convertKeyPairToPEM({
      ...keyPair,
      publicKey: convertPublicKeyPEMToPublicKey(pem),
    });
    expect(spki(result.publicKeyPEM)).toEqual(spki(publicKeyPEM));
  });

  test.each(['\n', '\r\n', '\r', ' ', '\t'])(
    'accepts key PEMs separated by %p across indentation and key formats',
    (separator) => {
      for (const [key, type, parse] of [
        [keyPair.privateKey, 'pkcs1', convertPrivateKeyPEMToPrivateKey],
        [keyPair.privateKey, 'pkcs8', convertPrivateKeyPEMToPrivateKey],
        [keyPair.publicKey, 'pkcs1', convertPublicKeyPEMToPublicKey],
        [keyPair.publicKey, 'spki', convertPublicKeyPEMToPublicKey],
      ] as const) {
        const pem = key.export({ type, format: 'pem' }).toString();
        for (const leading of ['', '  ', '\t']) {
          for (const trailing of ['', '  ', '\t']) {
            for (const finalSeparator of ['', separator]) {
              const input =
                pem
                  .trim()
                  .split('\n')
                  .map((line) => `${leading}${line}${trailing}`)
                  .join(separator) + finalSeparator;
              expect(parse(input).equals(key)).toBe(true);
            }
          }
        }
      }
    }
  );

  it('converts a mismatched pair without prematurely validating it', () => {
    const result = convertKeyPairPEMToKeyPair({ privateKeyPEM: otherPrivateKeyPEM, publicKeyPEM });
    const exported = convertKeyPairToPEM(result);
    expect(createPublicKey(exported.publicKeyPEM).equals(keyPair.publicKey)).toBe(true);
    expect(createPrivateKey(exported.privateKeyPEM).equals(otherKeyPair.privateKey)).toBe(true);
    expect(() => validateSelfSignedCertificate(certificateFixture(), result)).toThrow(
      'keyPair key mismatch'
    );
  });
});

describe('self-signed certificate validation through signed PEM', () => {
  it('accepts a valid serialized certificate and both exact validity endpoints', () => {
    const certificate = certificateFixture();
    for (const now of [
      certificate.validity.notBefore,
      certificate.validity.notAfter,
      new Date('2030-06-15T12:34:56Z'),
    ]) {
      jest.setSystemTime(now);
      expect(() => validateSelfSignedCertificate(certificate, keyPair)).not.toThrow();
    }
  });

  test.each([
    ['expired', 'Certificate validity expired'],
    ['future', 'Certificate validity expired'],
    ['issuer-mismatch', 'Certificate issuer hash does not match subject hash'],

    ['false-ku', 'X509v3 Key Usage: Digital Signature not present'],
    ['false-eku', 'X509v3 Extended Key Usage: Code Signing not present'],
  ])('rejects %s', (name, message) => {
    expect(() => validateSelfSignedCertificate(certificateFixture(name), keyPair)).toThrow(message);
  });

  test.each([
    ['absent-ku', 'X509v3 Key Usage: Digital Signature not present'],
    ['absent-eku', 'X509v3 Extended Key Usage: Code Signing not present'],
  ])('rejects truly %s with the intended usage diagnostic', (name, message) => {
    const certificate = certificateFixture(name);
    expect(() => validateSelfSignedCertificate(certificate, keyPair)).toThrow(message);
  });

  it('rejects a serialized invalid signature', () => {
    expect(() =>
      validateSelfSignedCertificate(certificateFixture('invalid-signature'), keyPair)
    ).toThrow('Certificate signature not valid');
  });

  it('rejects a certificate for another key before checking the private/public pair', () => {
    expect(() =>
      validateSelfSignedCertificate(certificateFixture(), {
        publicKey: otherKeyPair.publicKey,
        privateKey: keyPair.privateKey,
      })
    ).toThrow('Certificate pubic key does not match key pair public key');
  });

  it('preserves original certificate DER and encoded dates', () => {
    const pem = fixture('test-certificate.pem');
    const certificate = convertCertificatePEMToCertificate(pem);
    const output = convertCertificateToCertificatePEM(certificate);
    expect(der(output)).toEqual(der(pem));
    const native = new X509Certificate(output);
    expect(certificate.validity.notBefore.toISOString()).toBe(
      new Date(native.validFrom).toISOString()
    );
    expect(certificate.validity.notAfter.toISOString()).toBe(
      new Date(native.validTo).toISOString()
    );
  });

  test.each([
    ['2049-12-31T23:59:59.987Z', '2050-01-01T00:00:00.123Z'],
    ['2050-01-01T00:00:00.123Z', '2051-01-01T00:00:00.987Z'],
  ])(
    'generates independently verifiable certificates across time encoding boundaries (%s)',
    (before, after) => {
      const certificate = roundtripCertificate(
        generateSelfSignedCodeSigningCertificate({
          keyPair,
          commonName: 'Boundary',
          validityNotBefore: new Date(before),
          validityNotAfter: new Date(after),
        })
      );
      const native = new X509Certificate(convertCertificateToCertificatePEM(certificate));
      expect(native.verify(native.publicKey)).toBe(true);
      expect(certificate.validity.notBefore.toISOString()).toBe(
        before.replace(/\.\d{3}Z$/, '.000Z')
      );
      expect(certificate.validity.notAfter.toISOString()).toBe(after.replace(/\.\d{3}Z$/, '.000Z'));
      expect(
        spki(convertKeyPairToPEM({ ...keyPair, publicKey: certificate.publicKey }).publicKeyPEM)
      ).toEqual(spki(publicKeyPEM));
    }
  );
});

describe(signBufferRSASHA256AndVerify, () => {
  const certificate = convertCertificatePEMToCertificate(fixture('test-certificate.pem'));
  it('signs and verifies', () => {
    const signature = signBufferRSASHA256AndVerify(
      keyPair.privateKey,
      certificate,
      Buffer.from('hello', 'utf8')
    );
    expect(signature).toMatchSnapshot();
    expect(
      verify(
        'sha256',
        Buffer.from('hello'),
        new X509Certificate(fixture('test-certificate.pem')).publicKey,
        Buffer.from(signature, 'base64')
      )
    ).toBe(true);
  });

  test.each([
    Buffer.alloc(0),
    Buffer.from(Array.from({ length: 256 }, (_, byte) => byte)),
    Buffer.from([0, 255, 128, 0, 65]),
    Buffer.from('öäå 🌍 漢字 e\u0301', 'utf8'),
  ])('signs exact message bytes %p', (message) => {
    const signature = Buffer.from(
      signBufferRSASHA256AndVerify(keyPair.privateKey, certificate, message),
      'base64'
    );
    expect(verify('sha256', message, publicKeyPEM, signature)).toBe(true);
    expect(
      verify('sha256', Buffer.concat([message, Buffer.from([1])]), publicKeyPEM, signature)
    ).toBe(false);
  });

  it('rejects signing with a key that does not match the certificate', () => {
    expect(() =>
      signBufferRSASHA256AndVerify(otherKeyPair.privateKey, certificate, Buffer.from('hello'))
    ).toThrow('Signature generated with private key not valid for certificate');
  });
});

// Extract original signed bytes independently of the package's CSR verifier.
function verifyCSR(pem: string, algorithm = 'sha256') {
  const sequence = fromBER(der(pem)).result as Sequence;
  const fields = sequence.valueBlock.value;
  const signed = Buffer.from(fields[0]!.valueBeforeDecodeView);
  const signature = Buffer.from((fields[2] as import('asn1js').BitString).valueBlock.valueHexView);
  return verify(
    algorithm === 'pss' ? 'sha256' : algorithm,
    signed,
    algorithm === 'pss'
      ? { key: publicKeyPEM, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }
      : publicKeyPEM,
    signature
  );
}

function extensions(certificate: ReturnType<typeof certificateFixture>) {
  return AsnParser.parse(der(convertCertificateToCertificatePEM(certificate)), Certificate)
    .tbsCertificate.extensions!;
}

function extension(certificate: ReturnType<typeof certificateFixture>, oid: string) {
  return extensions(certificate).find((value) => value.extnID === oid);
}

const projectId = '12345678-1234-4abc-8def-123456789abc';

function issue(
  csrPEM = fixture('historical-csr.pem'),
  appId = projectId,
  scopeKey = '@example/test-app'
) {
  return roundtripCertificate(
    generateDevelopmentCertificateFromCSR(
      otherKeyPair.privateKey,
      certificateFixture('other-issuer'),
      convertCSRPEMToCSR(csrPEM),
      appId,
      scopeKey
    )
  );
}

describe('CSR proof of possession and issuer policy', () => {
  it('verifies PSS with an independent MGF hash without changing the issued public key', () => {
    const pem = fixture('pss-mgf384-csr.pem');
    const info = (fromBER(der(pem), { parseEmbedded: false }).result as Sequence).valueBlock
      .value[0] as Sequence;
    const publicKeyDER = Buffer.from(info.valueBlock.value[2]!.valueBeforeDecodeView);
    const certificate = new X509Certificate(convertCertificateToCertificatePEM(issue(pem)));
    expect(certificate.verify(createPublicKey(otherPrivateKeyPEM))).toBe(true);
    expect(certificate.publicKey.export({ type: 'spki', format: 'der' })).toEqual(publicKeyDER);
    expect(der(convertCSRToCSRPEM(convertCSRPEMToCSR(pem)))).toEqual(der(pem));
  });

  it('generates a CSR verified by native crypto and preserves its DER', () => {
    const pem = convertCSRToCSRPEM(generateCSR(keyPair, 'Test common name'));
    expect(verifyCSR(pem)).toBe(true);
    expect(der(convertCSRToCSRPEM(convertCSRPEMToCSR(pem)))).toEqual(der(pem));
  });

  test.each(['historical', 'external', 'pss', 'sha1', 'sha384', 'sha512', 'md5'])(
    'accepts historical %s signed CSR and preserves its signed bytes',
    (name) => {
      const pem = fixture(`${name}-csr.pem`);
      expect(verifyCSR(pem, ['historical', 'external'].includes(name) ? 'sha256' : name)).toBe(
        true
      );
      const exported = convertCSRToCSRPEM(convertCSRPEMToCSR(pem));
      expect(verifyCSR(exported, ['historical', 'external'].includes(name) ? 'sha256' : name)).toBe(
        true
      );
      expect(der(exported)).toEqual(der(pem));
      const signedBytes = (input: string) =>
        Buffer.from(
          (fromBER(der(input)).result as Sequence).valueBlock.value[0]!.valueBeforeDecodeView
        );
      expect(signedBytes(exported)).toEqual(signedBytes(pem));
      const certificate = issue(pem);
      expect(
        new X509Certificate(convertCertificateToCertificatePEM(certificate)).verify(
          createPublicKey(otherPrivateKeyPEM)
        )
      ).toBe(true);
    }
  );

  it('rejects tampered signed request content and malformed/truncated DER', () => {
    const original = der(fixture('historical-csr.pem'));
    const tampered = Buffer.from(original);
    const offset = tampered.indexOf(Buffer.from('Historical CSR'));
    expect(offset).toBeGreaterThan(0);
    tampered[offset] = tampered[offset]! ^ 1;
    const pem = (bytes: Buffer) =>
      `-----BEGIN CERTIFICATE REQUEST-----\n${bytes.toString('base64')}\n-----END CERTIFICATE REQUEST-----`;
    expect(() => issue(pem(tampered))).toThrow('CSR not self-signed');
    expect(() => convertCSRPEMToCSR(pem(original.subarray(0, original.length - 12)))).toThrow();
    expect(() =>
      convertCSRPEMToCSR(pem(Buffer.from([0x30, 0x84, 0xff, 0xff, 0xff, 0xff])))
    ).toThrow();
  });

  it('accepts the legacy NEW CERTIFICATE REQUEST label', () => {
    const pem = fixture('historical-csr.pem').replace(
      /CERTIFICATE REQUEST/g,
      'NEW CERTIFICATE REQUEST'
    );
    expect(der(convertCSRToCSRPEM(convertCSRPEMToCSR(pem)))).toEqual(
      der(fixture('historical-csr.pem'))
    );
  });

  it('rejects serialized tampering and a CSR signed by a different private key', () => {
    expect(verifyCSR(fixture('tampered-csr.pem'))).toBe(false);
    expect(() => issue(fixture('tampered-csr.pem'))).toThrow('CSR not self-signed');
    const csr = generateCSR(
      { publicKey: keyPair.publicKey, privateKey: otherKeyPair.privateKey },
      'Wrong proof'
    );
    expect(() => issue(convertCSRToCSRPEM(csr))).toThrow('CSR not self-signed');
  });

  test.each(['historical', 'requested-extensions'])(
    'copies subject/key but enforces issuer-owned usages and scope for %s',
    (name) => {
      const certificate = issue(fixture(`${name}-csr.pem`));
      const pem = convertCertificateToCertificatePEM(certificate);
      const native = new X509Certificate(pem);
      expect(native.verify(createPublicKey(otherPrivateKeyPEM))).toBe(true);
      expect(native.subject).toContain('CN=Historical CSR');
      expect(native.subject).toContain('O=Expo test fixtures');
      expect(native.issuer).toBe('CN=Fixture signing key');
      expect(native.publicKey.export({ type: 'spki', format: 'der' })).toEqual(spki(publicKeyPEM));
      const ku = extension(certificate, '2.5.29.15')!;
      expect(ku.critical).toBe(true);
      expect(AsnParser.parse(ku.extnValue, KeyUsage).toNumber()).toBe(
        KeyUsageFlags.digitalSignature
      );
      const eku = extension(certificate, '2.5.29.37')!;
      expect(eku.critical).toBe(true);
      expect(Array.from(AsnParser.parse(eku.extnValue, ExtendedKeyUsage))).toEqual([
        '1.3.6.1.5.5.7.3.3',
      ]);
      expect(extension(certificate, '2.5.29.19')).toBeUndefined();
      const expectedOID = '1.2.840.113556.1.8000.2554.43437.254.128.102.157.7894389.20439.2.1';
      expect(expoProjectInformationOID).toBe(expectedOID);
      expect(Array.from(extensions(certificate), (ext) => ext.extnID).sort()).toEqual([
        expectedOID,
        '2.5.29.15',
        '2.5.29.37',
      ]);
      const expo = extension(certificate, expectedOID)!;
      expect(expo.critical).toBe(false);
      expect(Buffer.from(expo.extnValue.buffer).toString()).toBe(`${projectId},@example/test-app`);
    }
  );

  // A 36-byte UUID, comma and 255-byte ASCII scope can reach 292 bytes.
  test.each([
    [127, [0x7f]],
    [128, [0x81, 0x80]],
    [255, [0x81, 0xff]],
    [256, [0x82, 0x01, 0x00]],
    [292, [0x82, 0x01, 0x24]],
  ] as const)('encodes a %i-byte project extension with the exact DER length', (length, header) => {
    const scope = '@example/'.padEnd(length - projectId.length - 1, 'a');
    const certificate = issue(undefined, projectId, scope);
    const payload = Buffer.from(`${projectId},${scope}`, 'utf8');
    const value = extension(certificate, expoProjectInformationOID)!.extnValue;
    expect(Buffer.from(value.buffer)).toEqual(payload);
    const octets = Buffer.concat([Buffer.from([0x04, ...header]), payload]);
    expect(der(convertCertificateToCertificatePEM(certificate)).includes(octets)).toBe(true);
  });

  it('preserves a legacy UUID v1 and slash-free scope through the CLI development CSR flow', () => {
    const legacyId = '12345678-1234-1abc-8def-123456789abc';
    const scope = 'Legacy_Scope-42';
    const commonName = `Development Certificate for ${legacyId}`;
    const csr = convertCSRToCSRPEM(generateCSR(keyPair, commonName));
    const certificate = issue(csr, legacyId, scope);
    const native = new X509Certificate(convertCertificateToCertificatePEM(certificate));
    expect(native.subject).toBe(`CN=${commonName}`);
    const value = extension(certificate, expoProjectInformationOID)!.extnValue;
    expect(Buffer.from(value.buffer).toString('utf8').split(',')).toEqual([legacyId, scope]);
  });

  test.each(['', 'café', '東京', '🚀', 'a,b', ' a', 'a ', 'a\nb', 'a\0b', 'a\x7f'])(
    'rejects a nonportable project ID or scope key %p',
    (value) => {
      expect(() => issue(undefined, value)).toThrow('Invalid project ID');
      expect(() => issue(undefined, projectId, value)).toThrow('Invalid scope key');
    }
  );

  test.each([256, 400])('rejects a %i-character scope key', (length) => {
    expect(() => issue(undefined, projectId, 'a'.repeat(length))).toThrow('Invalid scope key');
  });

  it('uses one issuance instant even if the month changes while computing validity', () => {
    jest.setSystemTime(new Date(2030, 5, 30, 23, 59, 59, 999));
    const changeDay = jest.spyOn(Date.prototype, 'setDate').mockImplementationOnce(function (
      this: Date,
      day
    ) {
      jest.advanceTimersByTime(1);
      // Only the first call is mocked. Delegate to the original calendar operation.
      return this.setDate(day);
    });
    try {
      expect(issue().validity).toEqual({
        notBefore: new Date(2030, 5, 29, 23, 59, 59),
        notAfter: new Date(2030, 6, 29, 23, 59, 59),
      });
    } finally {
      changeDay.mockRestore();
    }
  });

  test.each([
    // Crosses spring daylight saving time when the suite runs in America/New_York.
    ['2030-03-10T12:34:56.789Z', '2030-03-09T12:34:56.000Z', '2030-04-08T12:34:56.000Z'],
    ['2030-06-15T12:34:56.789Z', '2030-06-14T12:34:56.000Z', '2030-07-14T12:34:56.000Z'],
    ['2030-03-01T12:34:56.789Z', '2030-02-28T12:34:56.000Z', '2030-04-27T12:34:56.000Z'],
    ['2030-01-01T12:34:56.789Z', '2029-12-31T12:34:56.000Z', '2030-03-02T12:34:56.000Z'],
    ['2030-03-31T12:34:56.789Z', '2030-03-30T12:34:56.000Z', '2030-04-29T12:34:56.000Z'],
    // Leap day. Day 59 of March 2028 is 28 April.
    ['2028-03-01T12:34:56.789Z', '2028-02-29T12:34:56.000Z', '2028-04-28T12:34:56.000Z'],
    // Crosses autumn daylight saving time when the suite runs in America/New_York.
    ['2030-11-03T12:34:56.789Z', '2030-11-02T12:34:56.000Z', '2030-12-02T12:34:56.000Z'],
  ])('preserves local calendar calculation at %s', (now, before, after) => {
    jest.setSystemTime(new Date(now.replace('Z', '')));
    const certificate = issue();
    expect(certificate.validity.notBefore.toISOString()).toBe(
      new Date(before.replace('Z', '')).toISOString()
    );
    expect(certificate.validity.notAfter.toISOString()).toBe(
      new Date(after.replace('Z', '')).toISOString()
    );
    expect(roundtripCertificate(certificate).validity.notBefore.toISOString()).toBe(
      new Date(before.replace('Z', '')).toISOString()
    );
  });
});

// Exact instants for the zones that CI selects with TZ. The zone-independent table above
// cannot show the hour that a daylight saving change removes or adds.
const zoneCases: Record<string, [string, string, string, string][]> = {
  'America/New_York': [
    [
      'the spring change shortens the interval by one hour',
      '2030-03-10T16:34:56.789Z',
      '2030-03-09T17:34:56.000Z',
      '2030-04-08T16:34:56.000Z',
    ],
    [
      'the autumn change lengthens the interval by one hour',
      '2030-11-03T17:34:56.789Z',
      '2030-11-02T16:34:56.000Z',
      '2030-12-02T17:34:56.000Z',
    ],
    [
      'a start in the skipped spring hour moves one hour later',
      '2030-03-11T06:30:00.000Z',
      '2030-03-10T07:30:00.000Z',
      '2030-04-09T06:30:00.000Z',
    ],
  ],
  'Asia/Tokyo': [
    [
      'the local date, which is one day ahead of UTC, selects the month',
      '2030-06-30T16:00:00.000Z',
      '2030-06-29T16:00:00.000Z',
      '2030-08-28T16:00:00.000Z',
    ],
  ],
};

describe.each(Object.entries(zoneCases))('development validity in %s', (zone, cases) => {
  const inZone = process.env['TZ'] === zone ? test : test.skip;
  inZone.each(cases)('%s', (_case, now, before, after) => {
    jest.setSystemTime(new Date(now));
    const { notBefore, notAfter } = issue().validity;
    expect([notBefore.toISOString(), notAfter.toISOString()]).toEqual([before, after]);
  });
});

it('runs the zone-specific validity cases for the time zone that CI selects', () => {
  const zone = process.env['TZ'];
  // Without this check, a zone that has no cases would skip them all and still pass.
  if (process.env['CI'] && zone) expect(Object.keys(zoneCases)).toContain(zone);
});

describe('native public representation', () => {
  it('exposes native key roles and no Forge methods', () => {
    expect(keyPair.publicKey).toBeInstanceOf(KeyObject);
    expect(keyPair.privateKey).toBeInstanceOf(KeyObject);
    expect(keyPair.publicKey.type).toBe('public');
    expect(keyPair.privateKey.type).toBe('private');
    const certificate = certificateFixture();
    expect(certificate.publicKey).toBeInstanceOf(KeyObject);
    expect('verify' in certificate).toBe(false);
    expect('getExtension' in certificate).toBe(false);
    const csr = generateCSR(keyPair, 'Opaque CSR');
    expect('verify' in csr).toBe(false);
    expect('subject' in csr).toBe(false);
  });

  it('returns defensive dates derived from whole-second encoded validity', () => {
    const before = new Date('2030-01-01T00:00:00.987Z');
    const after = new Date('2031-01-01T00:00:00.123Z');
    const certificate = generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Dates',
      validityNotBefore: before,
      validityNotAfter: after,
    });
    expect(certificate.validity.notBefore.toISOString()).toBe('2030-01-01T00:00:00.000Z');
    expect(certificate.validity.notAfter.toISOString()).toBe('2031-01-01T00:00:00.000Z');
    before.setFullYear(1990);
    after.setFullYear(1990);
    certificate.validity.notBefore.setFullYear(1990);
    certificate.validity.notAfter.setFullYear(1990);
    expect(certificate.validity.notBefore.getUTCFullYear()).toBe(2030);
    expect(certificate.validity.notAfter.getUTCFullYear()).toBe(2031);
  });

  it('rejects private PEM at the public conversion boundary', () => {
    expect(() => convertPublicKeyPEMToPublicKey(privateKeyPEM)).toThrow();
    expect(() => convertPrivateKeyPEMToPrivateKey(publicKeyPEM)).toThrow();
    expect(() => convertPublicKeyPEMToPublicKey(privateKeyPEM + publicKeyPEM)).toThrow();
  });

  it('rejects non-RSA keys and incorrect key roles', () => {
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    expect(() =>
      convertPublicKeyPEMToPublicKey(
        ec.publicKey.export({ type: 'spki', format: 'pem' }).toString()
      )
    ).toThrow('RSA');
    expect(() =>
      convertPrivateKeyPEMToPrivateKey(
        ec.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()
      )
    ).toThrow('RSA');
    for (const badPair of [ec, { publicKey: keyPair.privateKey, privateKey: keyPair.publicKey }]) {
      expect(() => generateCSR(badPair, 'Wrong key')).toThrow();
      expect(() => convertKeyPairToPEM(badPair)).toThrow();
      expect(() =>
        generateSelfSignedCodeSigningCertificate({
          keyPair: badPair,
          commonName: 'Wrong key',
          validityNotBefore: new Date('2030-01-01'),
          validityNotAfter: new Date('2031-01-01'),
        })
      ).toThrow();
    }
    expect(() =>
      signBufferRSASHA256AndVerify(keyPair.publicKey, certificateFixture(), Buffer.alloc(0))
    ).toThrow();
  });
});

it('rejects restricted RSA-PSS keys at PEM conversion boundaries', () => {
  // Reuse the fixed RSA material with the standard restricted RSA-PSS algorithm identifier.
  for (const [key, type, label, convert] of [
    [createPublicKey(privateKeyPEM), 'spki', 'PUBLIC KEY', convertPublicKeyPEMToPublicKey],
    [createPrivateKey(privateKeyPEM), 'pkcs8', 'PRIVATE KEY', convertPrivateKeyPEMToPrivateKey],
  ] as const) {
    const parsed = fromBER(key.export({ type, format: 'der' })).result as Sequence;
    const algorithmIndex = type === 'spki' ? 0 : 1;
    (parsed.valueBlock.value[algorithmIndex] as Sequence).valueBlock.value = [
      new ObjectIdentifier({ value: '1.2.840.113549.1.1.10' }),
    ];
    const pem = `-----BEGIN ${label}-----\n${Buffer.from(parsed.toBER(false)).toString('base64')}\n-----END ${label}-----`;
    const native = type === 'spki' ? createPublicKey(pem) : createPrivateKey(pem);
    expect(native.asymmetricKeyType).toBe('rsa-pss');
    expect(() => convert(pem)).toThrow('Expected an RSA key');
  }
});

describe('key layout compatibility', () => {
  test.each([
    ['PKCS#1 private', keyPair.privateKey, 'pkcs1', convertPrivateKeyPEMToPrivateKey],
    ['PKCS#8 private', keyPair.privateKey, 'pkcs8', convertPrivateKeyPEMToPrivateKey],
    ['PKCS#1 public', keyPair.publicKey, 'pkcs1', convertPublicKeyPEMToPublicKey],
    ['SPKI public', keyPair.publicKey, 'spki', convertPublicKeyPEMToPublicKey],
  ] as const)(
    'recovers the original %s key from stored PEM layouts',
    (_label, key, type, parse) => {
      const pem = key.export({ type, format: 'pem' }).toString().trim();
      const lines = pem.split('\n');
      const alternate = key.type === 'public' ? otherKeyPair.publicKey : otherKeyPair.privateKey;
      const second = alternate.export({ type, format: 'pem' }).toString();
      const layouts = {
        compact: lines.join(''),
        // All ECMAScript WhiteSpace and LineTerminator characters, including the BOM.
        ...Object.fromEntries(
          Array.from(
            '\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff',
            (separator) => [separator.charCodeAt(0), lines.join(separator)]
          )
        ),
        headerJoined: pem.replace('\n', ''),
        footerJoined: pem.replace('\n-----END', '-----END'),
        quoted: '"' + pem + '"',
        prefixed: 'KEY=' + pem,
        doubleQuotedAssignment: 'KEY="' + pem + '"',
        singleQuotedAssignment: "KEY='" + lines.join('') + "'",
        mixedWhitespace: lines.join('\ufeff\u2003\u2029\v\t'),
        adjacent: pem + second,
        separate: pem + '\n' + second,
      };
      const failures = Object.entries(layouts)
        .filter(([, input]) => {
          try {
            return !parse(input).equals(key);
          } catch {
            return true;
          }
        })
        .map(([layout]) => layout);
      expect(failures).toEqual([]);
    }
  );

  test.each([
    ['escaped newlines', publicKeyPEM.replaceAll('\n', '\\n')],
    ['zero-width space', publicKeyPEM.replace('\n', '\u200b')],
    ['mismatched footer', publicKeyPEM.replace('END PUBLIC KEY', 'END PRIVATE KEY')],
    ['missing footer', publicKeyPEM.split('-----END')[0]!],
  ])('rejects %s in the first key even when a valid key follows', (_case, invalid) => {
    expect(() => convertPublicKeyPEMToPublicKey(invalid + publicKeyPEM)).toThrow();
  });

  it('preserves mixed key layouts through the pair converter', () => {
    const pair = convertKeyPairPEMToKeyPair({
      privateKeyPEM: privateKeyPEM.replace(/[\r\n]/g, ''),
      publicKeyPEM: publicKeyPEM.replace(/\r?\n/g, '\u00a0'),
    });
    expect(pair.privateKey.equals(keyPair.privateKey)).toBe(true);
    expect(pair.publicKey.equals(keyPair.publicKey)).toBe(true);
  });

  it('requires the first PEM block to have the requested role', () => {
    expect(() =>
      convertPublicKeyPEMToPublicKey(fixture('valid-certificate.pem') + publicKeyPEM)
    ).toThrow('Expected a public key PEM');
    expect(() => convertPrivateKeyPEMToPrivateKey(publicKeyPEM + privateKeyPEM)).toThrow(
      'Expected a private key PEM'
    );
    const encrypted = keyPair.privateKey
      .export({ type: 'pkcs8', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'fixture' })
      .toString();
    expect(() => convertPrivateKeyPEMToPrivateKey(encrypted)).toThrow('Expected a private key PEM');
  });

  it('rejects a passphrase-protected PKCS#1 private key', () => {
    const encrypted = keyPair.privateKey
      .export({ type: 'pkcs1', format: 'pem', cipher: 'aes-256-cbc', passphrase: 'fixture' })
      .toString();
    expect(encrypted).toMatch(/^-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n/);
    expect(() => convertPrivateKeyPEMToPrivateKey(encrypted)).toThrow(
      'Expected RSA PRIVATE KEY PEM'
    );
  });

  // Imports require padded Base64. Removing any padding character must fail.
  test.each([
    ['a PKCS#1 private key', privateKeyPEM, '==', convertPrivateKeyPEMToPrivateKey],
    ['a certificate', fixture('valid-certificate.pem'), '=', convertCertificatePEMToCertificate],
  ] as const)('rejects %s with missing Base64 padding', (_case, pem, padding, parse) => {
    const body = new RegExp(`${padding}(?=\\s*-----END)`);
    expect(pem).toMatch(body);
    expect(() => parse(pem)).not.toThrow();
    for (let kept = 0; kept < padding.length; kept++) {
      expect(() => parse(pem.replace(body, '='.repeat(kept)))).toThrow();
    }
  });

  test.each(['CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE'])(
    'reads compact %s through the public converter',
    (label) => {
      const pem = fixture('valid-certificate.pem');
      const input = pem.replaceAll('CERTIFICATE', label).replace(/[\r\n]/g, '');
      expect(
        der(convertCertificateToCertificatePEM(convertCertificatePEMToCertificate(input)))
      ).toEqual(der(pem));
    }
  );
  test.each(['', ' '])('reads a CSR joined with %p', (separator) => {
    const pem = fixture('historical-csr.pem');
    expect(der(convertCSRToCSRPEM(convertCSRPEMToCSR(pem.replace(/\r?\n/g, separator))))).toEqual(
      der(pem)
    );
  });
});

describe('public generation and validation contract', () => {
  const start = new Date('2030-01-01Z');
  const end = new Date('2031-01-01Z');
  const generate = (commonName: string, validityNotBefore = start, validityNotAfter = end) =>
    generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName,
      validityNotBefore,
      validityNotAfter,
    });
  it('creates a usable self-signed certificate with exactly the code-signing profile', () => {
    const cert = roundtripCertificate(generate('Expo test'));
    const pem = convertCertificateToCertificatePEM(cert);
    const native = new X509Certificate(pem);
    expect(native.subject).toBe('CN=Expo test');
    expect(native.issuer).toBe(native.subject);
    expect(native.publicKey.equals(keyPair.publicKey)).toBe(true);
    const { tbsCertificate: tbs, signatureAlgorithm } = AsnParser.parse(der(pem), Certificate);
    expect(tbs.version).toBe(2);
    const serial = Buffer.from(tbs.serialNumber);
    expect(serial[0]! & 128).toBe(0);
    expect(serial.some((byte) => byte !== 0)).toBe(true);
    expect(tbs.signature).toEqual(signatureAlgorithm);
    expect(signatureAlgorithm.algorithm).toBe('1.2.840.113549.1.1.11');
    // The schema maps an explicit NULL to JS null. Check its presence on the wire.
    const outer = fromBER(der(pem)).result as Sequence;
    const algorithm = outer.valueBlock.value[1] as Sequence;
    expect(Buffer.from(algorithm.valueBlock.value[1]!.valueBeforeDecodeView)).toEqual(
      Buffer.from([5, 0])
    );
    expect(tbs.extensions).toHaveLength(2);
    const ku = extension(cert, '2.5.29.15')!;
    const eku = extension(cert, '2.5.29.37')!;
    expect(ku.critical).toBe(true);
    expect(eku.critical).toBe(true);
    expect(AsnParser.parse(ku.extnValue, KeyUsage).toNumber()).toBe(KeyUsageFlags.digitalSignature);
    expect(Array.from(AsnParser.parse(eku.extnValue, ExtendedKeyUsage))).toEqual([
      '1.3.6.1.5.5.7.3.3',
    ]);
    validateSelfSignedCertificate(cert, keyPair);
    const message = Buffer.from('XXhelloYY').subarray(2, 7);
    const signature = signBufferRSASHA256AndVerify(keyPair.privateKey, cert, message);
    expect(
      verify('sha256', Buffer.from('hello'), native.publicKey, Buffer.from(signature, 'base64'))
    ).toBe(true);
  });

  test.each([
    [start, start],
    [end, start],
    [new Date(NaN), end],
    [start, new Date(NaN)],
  ])('rejects invalid interval %p to %p', (before, after) => {
    expect(() => generate('Dates', before, after)).toThrow(
      'validityNotAfter must be later than validityNotBefore'
    );
  });
  test.each([
    [100, 0],
    [200, 1000],
  ])(
    'accepts an 800 ms lifetime starting at offset %i ms and truncates each endpoint',
    (offset, encodedEnd) => {
      const before = new Date(+start + offset);
      const after = new Date(+before + 800);
      const cert = roundtripCertificate(generate('Short', before, after));
      expect(cert.validity).toEqual({ notBefore: start, notAfter: new Date(+start + encodedEnd) });
    }
  );
  test.each([+start - 1, +end + 1])(
    'rejects a time one millisecond outside the interval (%p)',
    (now) => {
      jest.setSystemTime(now);
      expect(() => validateSelfSignedCertificate(generate('Dates'), keyPair)).toThrow(
        'Certificate validity expired'
      );
    }
  );
  test.each([
    ["AZaz09 '()+,-./:=?", 19],
    ['Expo test', 19],
    ['Montréal', 12],
    ['東京', 12],
    ['🚀', 12],
    ['@expo/app_name', 12],
  ] as const)(
    'encodes the exact CSR common name %s with the intended ASN.1 string type',
    (name, tag) => {
      const pem = convertCSRToCSRPEM(generateCSR(keyPair, name));
      expect(verifyCSR(pem)).toBe(true);
      const outer = fromBER(der(pem)).result as Sequence;
      const info = outer.valueBlock.value[0] as Sequence;
      const subject = info.valueBlock.value[1] as Sequence;
      const rdn = subject.valueBlock.value[0] as Sequence;
      const attribute = rdn.valueBlock.value[0] as Sequence;
      const value = attribute.valueBlock.value[1]!;
      // Each example fits the short-form DER length.
      const bytes = Buffer.from(name, 'utf8');
      expect(Buffer.from(value.valueBeforeDecodeView)).toEqual(
        Buffer.concat([Buffer.from([tag, bytes.length]), bytes])
      );
    }
  );

  test.each(['', '\ud800', 'name\udfff'])(
    'rejects an empty or ill-formed common name %p',
    (name) => {
      expect(() => generateCSR(keyPair, name)).toThrow('Invalid distinguished name value');
      expect(() => generate(name)).toThrow('Invalid distinguished name value');
    }
  );

  it('preserves a Unicode subject in a self-signed certificate', () => {
    const name = '東京 🚀';
    expect(new X509Certificate(convertCertificateToCertificatePEM(generate(name))).subject).toBe(
      'CN=' + name
    );
  });
  it('preserves a Unicode common name through CSR generation and issuance', () => {
    const name = '東京 🚀';
    const pem = convertCSRToCSRPEM(generateCSR(keyPair, name));
    expect(verifyCSR(pem)).toBe(true);
    expect(new X509Certificate(convertCertificateToCertificatePEM(issue(pem))).subject).toBe(
      'CN=' + name
    );
  });
  it('rejects wrong issuer roles and non-RSA signing keys', () => {
    const ec = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const csr = generateCSR(keyPair, 'Requester');
    const cert = certificateFixture();
    expect(() => validateSelfSignedCertificate(cert, ec)).toThrow('Expected an RSA key');
    expect(() => signBufferRSASHA256AndVerify(ec.privateKey, cert, Buffer.alloc(0))).toThrow(
      'Expected an RSA key'
    );
    for (const [key, reason] of [
      [ec.privateKey, 'Expected an RSA key'],
      [keyPair.publicKey, 'Expected a private key'],
    ] as const) {
      expect(() => generateDevelopmentCertificateFromCSR(key, cert, csr, 'app', 'scope')).toThrow(
        reason
      );
    }
  });
});
