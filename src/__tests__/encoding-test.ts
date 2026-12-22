import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnParser, AsnSerializer, OctetString } from '@peculiar/asn1-schema';
import {
  AttributeTypeAndValue,
  AttributeValue,
  BasicConstraints,
  Certificate,
  ExtendedKeyUsage,
  KeyUsage,
  KeyUsageFlags,
  Name,
  RelativeDistinguishedName,
} from '@peculiar/asn1-x509';
import { BitString, fromBER, Sequence, ViewWriter } from 'asn1js';
import crypto, {
  constants,
  createPrivateKey,
  createPublicKey,
  sign,
  X509Certificate,
} from 'crypto';
import { readFileSync } from 'fs';
import path from 'path';

import { signedDER } from '../asn1';
import {
  CodeSigningCertificate,
  generateDevelopmentCertificateFromCSR,
  convertCertificatePEMToCertificate,
  convertCertificateToCertificatePEM,
  convertCSRToCSRPEM,
  convertKeyPairPEMToKeyPair,
  generateCSR,
  signBufferRSASHA256AndVerify,
  validateSelfSignedCertificate,
} from '../main';
import { CertificateSigningRequest, getCertificateData, getCSRData } from '../x509';
import { createCertificate } from '../x509Generation';

const privateKeyPEM = readFileSync(path.join(__dirname, 'fixtures/test-private-key.pem'), 'utf8');
const keyPair = convertKeyPairPEMToKeyPair({
  privateKeyPEM,
  publicKeyPEM: createPublicKey(privateKeyPEM).export({ type: 'spki', format: 'pem' }).toString(),
});
const der = (pem: string) => Buffer.from(pem.replace(/-----[^\n]+-----|\s/g, ''), 'base64');
const signatureParameters = (pem: string) => {
  const outer = fromBER(der(pem)).result as Sequence;
  const algorithm = outer.valueBlock.value[1] as Sequence;
  return Buffer.from(algorithm.valueBlock.value[1]!.valueBeforeDecodeView);
};
const attribute = (type: string, value: AttributeValue) =>
  new AttributeTypeAndValue({ type, value });
const name = new Name([
  new RelativeDistinguishedName([
    attribute('2.5.4.3', new AttributeValue({ utf8String: 'Expo 東京' })),
    attribute('2.5.4.10', new AttributeValue({ printableString: 'Expo' })),
  ]),
  new RelativeDistinguishedName([attribute('2.5.4.11', new AttributeValue({ utf8String: 'one' }))]),
  new RelativeDistinguishedName([
    attribute('2.5.4.11', new AttributeValue({ printableString: 'two' })),
  ]),
]);
const parameters = {
  publicKey: keyPair.publicKey,
  signingKey: keyPair.privateKey,
  subject: name,
  issuer: name,
  notBefore: new Date('2049-12-31T23:59:59.987Z'),
  notAfter: new Date('2050-01-01T00:00:01.123Z'),
  serialNumber: '0123456789abcdef01',
};

describe('generated ASN.1 contracts', () => {
  it('uses GeneralizedTime before 1950 and UTCTime from 1950 at whole-second precision', () => {
    const certificate = createCertificate({
      ...parameters,
      notBefore: new Date('1949-12-31T23:59:59.987Z'),
      notAfter: new Date('1950-01-01T00:00:01.123Z'),
    });
    const pem = convertCertificateToCertificatePEM(certificate);
    const validity = AsnParser.parse(der(pem), Certificate).tbsCertificate.validity;
    expect(validity.notBefore.generalTime?.toISOString()).toBe('1949-12-31T23:59:59.000Z');
    expect(validity.notAfter.utcTime?.toISOString()).toBe('1950-01-01T00:00:01.000Z');
    expect(certificate.validity.notBefore.toISOString()).toBe('1949-12-31T23:59:59.000Z');
    expect(certificate.validity.notAfter.toISOString()).toBe('1950-01-01T00:00:01.000Z');
    expect(new X509Certificate(pem).verify(keyPair.publicKey)).toBe(true);
  });

  test.each([
    ['007f123456789abcde', '7f123456789abcde'],
    ['000080', '0080'],
    ['000001', '01'],
  ])('encodes serial %s as a minimal positive INTEGER', (serialNumber, expected) => {
    const certificate = createCertificate({ ...parameters, serialNumber });
    const native = new X509Certificate(convertCertificateToCertificatePEM(certificate));
    expect(native.verify(keyPair.publicKey)).toBe(true);
    expect(
      Buffer.from(getCertificateData(certificate).parsed.tbsCertificate.serialNumber).toString(
        'hex'
      )
    ).toBe(expected);
  });

  it('does not expose certificate backing bytes or usage state through deep imports', () => {
    const certificate = createCertificate({
      ...parameters,
      notBefore: new Date('2020-01-01Z'),
      notAfter: new Date('2040-01-01Z'),
      extensions: [
        { name: 'keyUsage', critical: true, digitalSignature: false },
        { name: 'extKeyUsage', critical: true, codeSigning: true },
      ],
    });
    const original = convertCertificateToCertificatePEM(certificate);
    const exposed = getCertificateData(certificate);
    exposed.parsed.tbsCertificate.extensions!.find((ext) => ext.extnID === '2.5.29.15')!.extnValue =
      new OctetString(AsnSerializer.serialize(new KeyUsage(KeyUsageFlags.digitalSignature)));
    exposed.der.fill(0);
    exposed.native.raw.fill(0);
    expect(convertCertificateToCertificatePEM(certificate)).toBe(original);
    expect(() => validateSelfSignedCertificate(certificate, keyPair)).toThrow(
      'X509v3 Key Usage: Digital Signature not present'
    );
  });

  it('does not expose CSR backing bytes through deep imports', () => {
    const csr = generateCSR(keyPair, 'Owned CSR');
    const original = convertCSRToCSRPEM(csr);
    const exposed = getCSRData(csr);
    exposed.der.fill(0);
    exposed.parsed.certificationRequestInfo.subject.length = 0;
    expect(convertCSRToCSRPEM(csr)).toBe(original);
  });

  it('preserves name grouping/string tags, serials, CA usages and unknown extension bytes', () => {
    const certificate = createCertificate({
      ...parameters,
      extensions: [
        { name: 'basicConstraints', critical: true, cA: true, pathLenConstraint: 1 },
        { name: 'keyUsage', critical: true, keyCertSign: true, cRLSign: true },
        { id: '1.2.3.4.5', value: new Uint8Array([0, 255, 128, 1]) },
      ],
    });
    const pem = convertCertificateToCertificatePEM(certificate);
    const parsed = AsnParser.parse(der(pem), Certificate);
    const tbs = parsed.tbsCertificate;
    const native = new X509Certificate(pem);
    expect(native.verify(keyPair.publicKey)).toBe(true);
    expect(tbs.version).toBe(2);
    expect(Buffer.from(tbs.serialNumber).toString('hex')).toBe(parameters.serialNumber);
    expect(Buffer.from(AsnSerializer.serialize(tbs.subject))).toEqual(
      Buffer.from(AsnSerializer.serialize(name))
    );
    expect(Buffer.from(AsnSerializer.serialize(tbs.issuer))).toEqual(
      Buffer.from(AsnSerializer.serialize(name))
    );
    expect(tbs.validity.notBefore.utcTime?.toISOString()).toBe('2049-12-31T23:59:59.000Z');
    expect(tbs.validity.notAfter.generalTime?.toISOString()).toBe('2050-01-01T00:00:01.000Z');
    expect(parsed.signatureAlgorithm.algorithm).toBe('1.2.840.113549.1.1.11');
    expect(signatureParameters(pem)).toEqual(Buffer.from([5, 0]));
    expect(tbs.signature).toEqual(parsed.signatureAlgorithm);
    const basic = tbs.extensions!.find((extension) => extension.extnID === '2.5.29.19')!;
    expect(basic.critical).toBe(true);
    expect(AsnParser.parse(basic.extnValue, BasicConstraints)).toMatchObject({
      cA: true,
      pathLenConstraint: 1,
    });
    const usage = tbs.extensions!.find((extension) => extension.extnID === '2.5.29.15')!;
    expect(AsnParser.parse(usage.extnValue, KeyUsage).toNumber()).toBe(
      KeyUsageFlags.keyCertSign | KeyUsageFlags.cRLSign
    );
    expect(
      Buffer.from(
        tbs.extensions!.find((extension) => extension.extnID === '1.2.3.4.5')!.extnValue.buffer
      )
    ).toEqual(Buffer.from([0, 255, 128, 1]));
    expect(
      der(convertCertificateToCertificatePEM(convertCertificatePEMToCertificate(pem)))
    ).toEqual(der(pem));
  });

  it('generates CSR v1 with explicit SHA256/RSA parameters and empty attributes', () => {
    const pem = convertCSRToCSRPEM(generateCSR(keyPair, 'Generated CSR'));
    const parsed = AsnParser.parse(der(pem), CertificationRequest);
    expect(parsed.certificationRequestInfo.version).toBe(0);
    expect(parsed.certificationRequestInfo.attributes).toHaveLength(0);
    expect(parsed.signatureAlgorithm.algorithm).toBe('1.2.840.113549.1.1.11');
    expect(signatureParameters(pem)).toEqual(Buffer.from([5, 0]));
    // The required empty [0] attributes field must be encoded, not merely supplied by parser defaults.
    expect(Buffer.from(parsed.certificationRequestInfoRaw!).subarray(-2)).toEqual(
      Buffer.from([0xa0, 0])
    );
  });

  it('compares encoded issuer/subject names even when their native display strings match', () => {
    const subject = new Name([
      new RelativeDistinguishedName([
        attribute('2.5.4.3', new AttributeValue({ utf8String: 'Same name' })),
      ]),
    ]);
    const issuer = new Name([
      new RelativeDistinguishedName([
        attribute('2.5.4.3', new AttributeValue({ printableString: 'Same name' })),
      ]),
    ]);
    const certificate = createCertificate({
      ...parameters,
      subject,
      issuer,
      extensions: [
        { name: 'keyUsage', critical: true, digitalSignature: true },
        { name: 'extKeyUsage', critical: true, codeSigning: true },
      ],
    });
    const native = new X509Certificate(convertCertificateToCertificatePEM(certificate));
    expect(native.subject).toBe(native.issuer);
    expect(() => validateSelfSignedCertificate(certificate, keyPair)).toThrow(
      'Certificate issuer hash does not match subject hash'
    );
  });
});

describe('certificate builder and original bytes', () => {
  it('maps script name attributes and encodes omitted CA options and empty EKU', () => {
    const certificate = createCertificate({
      ...parameters,
      subject: [
        { name: 'countryName', value: 'US' },
        { shortName: 'ST', value: 'California' },
        { name: 'localityName', value: 'Palo Alto' },
        { name: 'organizationName', value: 'Expo' },
        { shortName: 'OU', value: 'Engineering' },
      ],
      extensions: [{ name: 'basicConstraints' }, { name: 'extKeyUsage', codeSigning: false }],
    });
    const { parsed, native } = getCertificateData(certificate);
    expect(native.subject.split('\n')).toEqual([
      'C=US',
      'ST=California',
      'L=Palo Alto',
      'O=Expo',
      'OU=Engineering',
    ]);
    const [basic, eku] = parsed.tbsCertificate.extensions!;
    const constraints = AsnParser.parse(basic!.extnValue, BasicConstraints);
    expect(constraints.cA).toBe(false);
    expect(constraints.pathLenConstraint).toBeUndefined();
    expect(Buffer.from(eku!.extnValue.buffer)).toEqual(Buffer.from([48, 0]));
  });
  it('requires a recognized name and complete custom extensions', () => {
    expect(() =>
      createCertificate({ ...parameters, subject: [{ name: 'countryName', value: '東京' }] })
    ).toThrow('Invalid country name');
    expect(() => createCertificate({ ...parameters, subject: [{ value: 'unknown' }] })).toThrow(
      'Unknown distinguished name attribute'
    );
    expect(() => createCertificate({ ...parameters, extensions: [{ id: '1.2.3' }] })).toThrow(
      'Extension value required'
    );
    expect(() => createCertificate({ ...parameters, extensions: [{ value: 'data' }] })).toThrow(
      'Extension OID required'
    );
    expect(() => createCertificate({ ...parameters, notBefore: new Date(NaN) })).toThrow(
      'Invalid certificate date'
    );
  });
  test.each([0, 2])(
    'imports version %i without extensions and rejects missing signing usage',
    (version) => {
      const cert = createCertificate({
        ...parameters,
        notBefore: new Date('2020-01-01Z'),
        notAfter: new Date('2100-01-01Z'),
      });
      const { tbsCertificate: tbs } = getCertificateData(cert).parsed;
      tbs.version = version;
      const parsed = new CodeSigningCertificate(signedDER(tbs, keyPair.privateKey));
      expect(getCertificateData(parsed).native.verify(keyPair.publicKey)).toBe(true);
      expect(() => validateSelfSignedCertificate(parsed, keyPair)).toThrow(
        'Digital Signature not present'
      );
    }
  );
  it('copies the selected byte range of a typed array', () => {
    const bytes = getCertificateData(createCertificate(parameters)).der;
    const padded = new Uint8Array(bytes.length + 4);
    padded.set(bytes, 2);
    const parsed = new CodeSigningCertificate(padded.subarray(2, -2));
    padded.fill(0);
    expect(getCertificateData(parsed).der).toEqual(bytes);
  });
  it('carries grouped request and issuer names through public issuance with distinct keys', () => {
    const issuer = createCertificate({
      ...parameters,
      issuer: [{ name: 'commonName', value: 'Distinct root' }],
    });
    const other = createPrivateKey(
      readFileSync(path.join(__dirname, 'fixtures/other-private-key.pem'))
    );
    const requester = { privateKey: other, publicKey: createPublicKey(other) };
    const info = getCSRData(generateCSR(requester, 'Request')).parsed.certificationRequestInfo;
    info.subject = new Name([...name.slice(1), name[0]!]);
    const request = new CertificateSigningRequest(signedDER(info, other));
    const issued = generateDevelopmentCertificateFromCSR(
      keyPair.privateKey,
      issuer,
      request,
      'app',
      'scope'
    );
    const { native, parsed } = getCertificateData(issued);
    expect(native.verify(keyPair.publicKey)).toBe(true);
    expect(native.publicKey.equals(requester.publicKey)).toBe(true);
    expect(Buffer.from(AsnSerializer.serialize(parsed.tbsCertificate.subject))).toEqual(
      Buffer.from(AsnSerializer.serialize(info.subject))
    );
    expect(Buffer.from(AsnSerializer.serialize(parsed.tbsCertificate.issuer))).toEqual(
      Buffer.from(AsnSerializer.serialize(getCertificateData(issuer).parsed.tbsCertificate.subject))
    );
  });
});

it('supports standalone, size-only and writer serialization of the exact signed sequence', () => {
  // Observe the actual child supplied to asn1js without exporting a private production class.
  const serialize = jest.spyOn(Sequence.prototype, 'toBER');
  try {
    const pem = convertCSRToCSRPEM(generateCSR(keyPair, 'Serialization'));
    const expected = (fromBER(der(pem)).result as Sequence).valueBlock.value[0]!
      .valueBeforeDecodeView;
    const envelope = serialize.mock.contexts.find(
      (sequence) => sequence.valueBlock.value[2] instanceof BitString
    );
    const content = envelope!.valueBlock.value[0]!;
    expect(content.toBER(true).byteLength).toBe(expected.byteLength);
    const writer = new ViewWriter();
    expect(content.toBER(false, writer).byteLength).toBe(0);
    expect(Buffer.from(writer.final())).toEqual(Buffer.from(expected));
    const bytes = Buffer.from(content.toBER());
    expect(bytes).toEqual(Buffer.from(expected));
    bytes.fill(0);
    expect(Buffer.from(content.toBER())).toEqual(Buffer.from(expected));
  } finally {
    serialize.mockRestore();
  }
});

it('validates a self-signed PSS certificate and rejects inconsistent PSS parameters', () => {
  const profile = createCertificate({
    ...parameters,
    notBefore: new Date('2020-01-01Z'),
    notAfter: new Date('2100-01-01Z'),
    extensions: [
      { name: 'keyUsage', digitalSignature: true, keyCertSign: true },
      { name: 'extKeyUsage', codeSigning: true },
    ],
  });
  const cert = getCertificateData(profile).parsed;
  const requestAlgorithm = (file: string) =>
    AsnParser.parse(
      der(readFileSync(path.join(__dirname, 'fixtures', file), 'utf8')),
      CertificationRequest
    ).signatureAlgorithm;
  cert.signatureAlgorithm = requestAlgorithm('pss-csr.pem');
  cert.tbsCertificate.signature = cert.signatureAlgorithm;
  const signature = sign('sha256', Buffer.from(AsnSerializer.serialize(cert.tbsCertificate)), {
    key: keyPair.privateKey,
    padding: constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32,
  });
  cert.signatureValue = Uint8Array.from(signature).buffer;
  const bytes = Buffer.from(AsnSerializer.serialize(cert));
  expect(new X509Certificate(bytes).verify(keyPair.publicKey)).toBe(true);
  validateSelfSignedCertificate(new CodeSigningCertificate(bytes), keyPair);
  cert.signatureAlgorithm = requestAlgorithm('pss-mgf384-csr.pem');
  expect(() => new CodeSigningCertificate(Buffer.from(AsnSerializer.serialize(cert)))).toThrow(
    'Certificate signature algorithms do not match'
  );
});

describe('usage extension encodings from other issuers', () => {
  const validate = (extensions: { id: string; value: Uint8Array }[]) => () =>
    validateSelfSignedCertificate(
      createCertificate({
        ...parameters,
        notBefore: new Date('2020-01-01Z'),
        notAfter: new Date('2100-01-01Z'),
        extensions: extensions.map((extension) => ({ ...extension, critical: true })),
      }),
      keyPair
    );
  const keyUsage = (...bytes: number[]) => ({ id: '2.5.29.15', value: Uint8Array.from(bytes) });
  const extendedKeyUsage = (...usages: string[]) => ({
    id: '2.5.29.37',
    value: new Uint8Array(AsnSerializer.serialize(new ExtendedKeyUsage(usages))),
  });
  const serverAuth = '1.3.6.1.5.5.7.3.1';
  const codeSigning = '1.3.6.1.5.5.7.3.3';

  test.each([
    ['digitalSignature in one byte', [3, 2, 7, 0x80]],
    // decipherOnly is the ninth usage bit and needs a second byte.
    ['digitalSignature with decipherOnly', [3, 3, 7, 0x80, 0x80]],
    ['every defined usage', [3, 3, 7, 0xff, 0x80]],
  ])('accepts Key Usage with %s', (_case, bytes) => {
    expect(validate([keyUsage(...bytes), extendedKeyUsage(codeSigning)])).not.toThrow();
  });

  test.each([
    ['no usage bits', [3, 1, 0]],
    ['decipherOnly alone', [3, 3, 7, 0x00, 0x80]],
    ['every usage except digitalSignature', [3, 3, 7, 0x7f, 0x80]],
  ])('rejects Key Usage with %s', (_case, bytes) => {
    expect(validate([keyUsage(...bytes), extendedKeyUsage(codeSigning)])).toThrow(
      'X509v3 Key Usage: Digital Signature not present'
    );
  });

  test.each([[[serverAuth, codeSigning]], [[codeSigning, serverAuth]]])(
    'accepts code signing at any position in Extended Key Usage %p',
    (usages) => {
      expect(validate([keyUsage(3, 2, 7, 0x80), extendedKeyUsage(...usages)])).not.toThrow();
    }
  );

  it('rejects Extended Key Usage that lists only other purposes', () => {
    expect(validate([keyUsage(3, 2, 7, 0x80), extendedKeyUsage(serverAuth)])).toThrow(
      'X509v3 Extended Key Usage: Code Signing not present'
    );
  });
});

it('rejects plain objects at the owned certificate and CSR boundaries', () => {
  expect(() => convertCertificateToCertificatePEM({} as CodeSigningCertificate)).toThrow(
    'Expected package-owned certificate'
  );
  expect(() => convertCSRToCSRPEM({} as CertificateSigningRequest)).toThrow(
    'Expected package-owned CSR'
  );
  // An object that only imitates the public getters is not a certificate.
  const certificate = convertCertificatePEMToCertificate(
    readFileSync(path.join(__dirname, 'fixtures/valid-certificate.pem'), 'utf8')
  );
  const imitation = {
    publicKey: certificate.publicKey,
    validity: certificate.validity,
  } as CodeSigningCertificate;
  const csr = generateCSR(keyPair, 'Owned boundary');
  for (const operation of [
    () => validateSelfSignedCertificate(imitation, keyPair),
    () => signBufferRSASHA256AndVerify(keyPair.privateKey, imitation, Buffer.from('message')),
    () => generateDevelopmentCertificateFromCSR(keyPair.privateKey, imitation, csr, 'app', 'scope'),
  ]) {
    expect(operation).toThrow('Expected package-owned certificate');
  }
  expect(() =>
    generateDevelopmentCertificateFromCSR(
      keyPair.privateKey,
      certificate,
      {} as CertificateSigningRequest,
      'app',
      'scope'
    )
  ).toThrow('Expected package-owned CSR');
});

// Control the high bit explicitly. A random assertion on the encoded length would be flaky
// because DER removes redundant leading zeroes.
test.each([0x01, 0x7f, 0x81, 0xff])(
  'preserves the nine-byte serial policy for leading byte %i',
  (first) => {
    const rng: { randomBytes: (size: number) => Buffer } = crypto;
    const random = jest.spyOn(rng, 'randomBytes').mockImplementation((size) => {
      const bytes = Buffer.alloc(size, 0x5a);
      bytes[0] = first;
      return bytes;
    });
    try {
      const { serialNumber: _serial, ...options } = parameters;
      const cert = createCertificate(options);
      const serial = Buffer.from(getCertificateData(cert).parsed.tbsCertificate.serialNumber);
      expect(serial).toEqual(Buffer.from([first & 127, ...Array<number>(8).fill(0x5a)]));
    } finally {
      random.mockRestore();
    }
  }
);

test.each([0, 128])('never issues a zero serial after clearing the leading bit of %i', (first) => {
  const rng: { randomBytes: (size: number) => Buffer } = crypto;
  const random = jest
    .spyOn(rng, 'randomBytes')
    .mockImplementationOnce((size) => {
      const bytes = Buffer.alloc(size);
      bytes[0] = first;
      return bytes;
    })
    .mockImplementation((size) => Buffer.alloc(size, 1));
  try {
    const { serialNumber: _serial, ...options } = parameters;
    const cert = createCertificate(options);
    const serial = Buffer.from(getCertificateData(cert).parsed.tbsCertificate.serialNumber);
    expect(random.mock.calls).toEqual([[9], [9]]);
    expect(serial).toEqual(Buffer.alloc(9, 1));
  } finally {
    random.mockRestore();
  }
});

it('accepts exactly the all-valid combination of the eight validation predicates', () => {
  const otherPrivate = createPrivateKey(
    readFileSync(path.join(__dirname, 'fixtures/other-private-key.pem'))
  );
  const otherPublic = createPublicKey(otherPrivate);
  const reasons = [
    'Certificate issuer hash',
    'Certificate validity expired',
    'Digital Signature not present',
    'Code Signing not present',
    'Certificate signature not valid',
    'Expected a private key',
    'Certificate pubic key does not match',
    'keyPair key mismatch',
  ];
  jest.useFakeTimers({ now: new Date('2030-01-01Z') });
  try {
    // Five independent certificate conditions, then three supplied-key conditions per certificate.
    for (let flags = 0; flags < 32; flags++) {
      const cert = createCertificate({
        ...parameters,
        issuer: flags & 1 ? name : [{ name: 'commonName', value: 'Another issuer' }],
        notBefore: new Date('2020-01-01Z'),
        notAfter: new Date(flags & 2 ? '2040-01-01Z' : '2029-01-01Z'),
        extensions: [
          { name: 'keyUsage', digitalSignature: Boolean(flags & 4), keyCertSign: true },
          { name: 'extKeyUsage', codeSigning: Boolean(flags & 8) },
        ],
        signingKey: flags & 16 ? keyPair.privateKey : otherPrivate,
      });
      for (let keys = 0; keys < 8; keys++) {
        const publicMatches = Boolean(keys & 1);
        const pairMatches = Boolean(keys & 2);
        const validRole = Boolean(keys & 4);
        const publicKey = publicMatches ? keyPair.publicKey : otherPublic;
        const privateKey = publicMatches === pairMatches ? keyPair.privateKey : otherPrivate;
        const supplied = {
          publicKey,
          privateKey: validRole ? privateKey : createPublicKey(privateKey),
        };
        const valid = [
          Boolean(flags & 1),
          Boolean(flags & 2),
          Boolean(flags & 4),
          Boolean(flags & 8),
          Boolean(flags & 16),
          validRole,
          publicMatches,
          pairMatches,
        ];
        const firstFailure = valid.indexOf(false);
        const validate = () => validateSelfSignedCertificate(cert, supplied);
        if (firstFailure === -1) expect(validate).not.toThrow();
        else expect(validate).toThrow(reasons[firstFailure]!);
      }
    }
  } finally {
    jest.useRealTimers();
  }
});
