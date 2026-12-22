import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnParser, AsnSerializer, OctetString } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier, Certificate, Extension } from '@peculiar/asn1-x509';
import { BitString, Constructed, fromBER, Integer, ObjectIdentifier, Sequence } from 'asn1js';
import { readFileSync } from 'fs';
import path from 'path';

import { convertCertificatePEMToCertificate, convertCSRPEMToCSR } from '../main';

const fixtureDER = (name: string) =>
  Buffer.from(
    readFileSync(path.join(__dirname, 'fixtures', name), 'utf8').replace(
      /-----[^\n]+-----|\s/g,
      ''
    ),
    'base64'
  );
const pem = (bytes: Buffer | ArrayBuffer, label: string) =>
  `-----BEGIN ${label}-----\n${Buffer.from(bytes instanceof ArrayBuffer ? new Uint8Array(bytes) : bytes).toString('base64')}\n-----END ${label}-----`;
const certificateDER = fixtureDER('valid-certificate.pem');
const csrDER = fixtureDER('historical-csr.pem');
const certificate = () => AsnParser.parse(certificateDER, Certificate);
const csr = () => AsnParser.parse(csrDER, CertificationRequest);
const parseCertificate = (value: Certificate) =>
  convertCertificatePEMToCertificate(pem(AsnSerializer.serialize(value), 'CERTIFICATE'));
const parseCSR = (value: CertificationRequest) =>
  convertCSRPEMToCSR(pem(AsnSerializer.serialize(value), 'CERTIFICATE REQUEST'));

describe('strict certificate and CSR parser boundaries', () => {
  test.each([
    [
      'CERTIFICATE',
      certificateDER,
      convertCertificatePEMToCertificate,
      pem(csrDER, 'CERTIFICATE REQUEST'),
    ],
    ['CERTIFICATE REQUEST', csrDER, convertCSRPEMToCSR, pem(certificateDER, 'CERTIFICATE')],
  ] as const)(
    'requires a complete first %s block when PEMs are adjacent',
    (label, bytes, parse, other) => {
      const first = pem(bytes, label).replaceAll('\n', '');
      const footer = `-----END ${label}-----`;
      expect(() => parse(first + other.replaceAll('\n', ''))).not.toThrow();
      expect(() => parse(first.replace(footer, '') + first)).toThrow();
      expect(() => parse(first.replace(footer, '-----END PUBLIC KEY-----') + first)).toThrow();
    }
  );

  test.each([
    [certificateDER, 'CERTIFICATE', convertCertificatePEMToCertificate],
    [csrDER, 'CERTIFICATE REQUEST', convertCSRPEMToCSR],
  ] as const)('rejects trailing bytes and truncated input', (bytes, label, parse) => {
    expect(() => parse(pem(Buffer.concat([bytes, Buffer.from([0])]), label))).toThrow();
    expect(() => parse(pem(Buffer.concat([bytes, bytes]), label))).toThrow();
    expect(() => parse(pem(bytes.subarray(0, bytes.length - 1), label))).toThrow();
  });

  test.each(['2.5.29.15', '2.5.29.37'])('rejects duplicate usage extension %s', (oid) => {
    const value = certificate();
    value.tbsCertificate.extensions!.push(
      value.tbsCertificate.extensions!.find((ext) => ext.extnID === oid)!
    );
    expect(() => parseCertificate(value)).toThrow('Duplicate certificate extension');
  });

  test.each(['2.5.29.15', '2.5.29.37'])('rejects malformed usage extension %s', (oid) => {
    const value = certificate();
    const index = value.tbsCertificate.extensions!.findIndex((ext) => ext.extnID === oid);
    value.tbsCertificate.extensions![index] = new Extension({
      extnID: oid,
      critical: true,
      extnValue: new OctetString(new Uint8Array([0x05, 0x00])),
    });
    expect(() => parseCertificate(value)).toThrow();
  });

  test.each([
    [0x03, 0x02, 0x07, 0x81],
    [0x03, 0x01, 0x01],
  ])('rejects malformed Key Usage padding %p', (...bytes) => {
    const value = certificate();
    value.tbsCertificate.extensions!.find((ext) => ext.extnID === '2.5.29.15')!.extnValue =
      new OctetString(Uint8Array.from(bytes));
    expect(() => parseCertificate(value)).toThrow('Invalid Key Usage BIT STRING');
  });

  test.each([
    ['implicit SHA-1', undefined],
    ['SHA-384', '2.16.840.1.101.3.4.2.2'],
    ['SHA-512', '2.16.840.1.101.3.4.2.3'],
  ] as const)('rejects RSA-PSS with %s during certificate and CSR import', (_name, oid) => {
    const parameters = new Sequence();
    if (oid) {
      parameters.valueBlock.value.push(
        new Constructed({
          idBlock: { tagClass: 3, tagNumber: 0 },
          value: [new Sequence({ value: [new ObjectIdentifier({ value: oid })] })],
        })
      );
    }
    const pss = new AlgorithmIdentifier({
      algorithm: '1.2.840.113549.1.1.10',
      parameters: parameters.toBER(false),
    });
    const cert = certificate();
    cert.signatureAlgorithm = cert.tbsCertificate.signature = pss;
    const request = csr();
    request.signatureAlgorithm = pss;
    expect(() => parseCertificate(cert)).toThrow('Unsupported RSA-PSS signature hash');
    expect(() => parseCSR(request)).toThrow('Unsupported RSA-PSS signature hash');
  });

  const nullParameters = new Uint8Array([5, 0]).buffer;
  const pssParameters = (...trailer: Constructed[]) =>
    new AlgorithmIdentifier({
      algorithm: '1.2.840.113549.1.1.10',
      parameters: new Sequence({
        value: [
          new Constructed({
            idBlock: { tagClass: 3, tagNumber: 0 },
            value: [
              new Sequence({ value: [new ObjectIdentifier({ value: '2.16.840.1.101.3.4.2.1' })] }),
            ],
          }),
          ...trailer,
        ],
      }).toBER(false),
    });
  // After the first pair, each pair encodes the same verification parameters differently.
  test.each([
    [
      'a different digest',
      new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.11', parameters: nullParameters }),
      new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.12', parameters: nullParameters }),
    ],
    [
      'the alternative SHA-1 signature identifier',
      new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.5', parameters: nullParameters }),
      new AlgorithmIdentifier({ algorithm: '1.3.14.3.2.29', parameters: nullParameters }),
    ],
    [
      'omitted NULL parameters',
      new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.11', parameters: nullParameters }),
      new AlgorithmIdentifier({ algorithm: '1.2.840.113549.1.1.11' }),
    ],
    [
      'an explicit default RSA-PSS trailer',
      pssParameters(),
      pssParameters(
        new Constructed({
          idBlock: { tagClass: 3, tagNumber: 3 },
          value: [new Integer({ value: 1 })],
        })
      ),
    ],
  ])('rejects an outer certificate signature algorithm with %s', (_case, inner, outer) => {
    for (const [signed, unsigned] of [
      [inner, outer],
      [outer, inner],
    ] as const) {
      const value = certificate();
      value.tbsCertificate.signature = signed;
      value.signatureAlgorithm = unsigned;
      expect(() => parseCertificate(value)).toThrow(
        'Certificate signature algorithms do not match'
      );
    }
    // Either encoding is acceptable when both fields agree.
    for (const algorithm of [inner, outer]) {
      const value = certificate();
      value.tbsCertificate.signature = value.signatureAlgorithm = algorithm;
      expect(() => parseCertificate(value)).not.toThrow();
    }
  });

  it('rejects unsupported CSR signature algorithms and inappropriate parameters', () => {
    const unknown = csr();
    unknown.signatureAlgorithm.algorithm = '1.2.3.4.5';
    expect(() => parseCSR(unknown)).toThrow('Unsupported RSA signature algorithm');
    const parameters = csr();
    parameters.signatureAlgorithm.parameters = new Uint8Array([0x04, 0x01, 0x00]).buffer;
    expect(() => parseCSR(parameters)).toThrow('Invalid RSA algorithm parameters');
  });

  test.each([
    [certificateDER, 'CERTIFICATE', convertCertificatePEMToCertificate],
    [csrDER, 'CERTIFICATE REQUEST', convertCSRPEMToCSR],
  ] as const)('rejects nonzero signature BIT STRING unused bits', (bytes, label, parse) => {
    const value = fromBER(bytes).result as Sequence;
    (value.valueBlock.value[2] as BitString).valueBlock.unusedBits = 1;
    expect(() => parse(pem(value.toBER(false), label))).toThrow(
      'Invalid RSA key or signature BIT STRING'
    );
  });
});

describe('signed object structure', () => {
  it('requires a sequence containing exactly three fields', () => {
    expect(() => convertCSRPEMToCSR(pem(Buffer.from([5, 0]), 'CERTIFICATE REQUEST'))).toThrow(
      'Expected ASN.1 SEQUENCE'
    );
    expect(() => convertCSRPEMToCSR(pem(Buffer.from([48, 0]), 'CERTIFICATE REQUEST'))).toThrow(
      'Invalid signed ASN.1 object'
    );
  });
  it('requires a two-field public key structure', () => {
    const outer = fromBER(csrDER).result as Sequence;
    const info = outer.valueBlock.value[0] as Sequence;
    const key = info.valueBlock.value[2] as Sequence;
    key.valueBlock.value.pop();
    expect(() => convertCSRPEMToCSR(pem(outer.toBER(false), 'CERTIFICATE REQUEST'))).toThrow(
      'Invalid SubjectPublicKeyInfo'
    );
  });
  it('rejects unsupported request versions', () => {
    const request = csr();
    request.certificationRequestInfo.version = 1;
    expect(() => parseCSR(request)).toThrow('Unsupported CSR version');
  });
  test.each(['1.2.840.10045.2.1', '1.2.840.113549.1.1.10'])(
    'requires RSA SPKI for %s',
    (algorithm) => {
      const request = csr();
      request.certificationRequestInfo.subjectPKInfo.algorithm.algorithm = algorithm;
      expect(() => parseCSR(request)).toThrow('Expected RSA public key');
      const cert = certificate();
      cert.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm = algorithm;
      expect(() => parseCertificate(cert)).toThrow('Expected RSA public key');
    }
  );
  it('rejects an outer length that native X509 normalizes', () => {
    expect(certificateDER[1]).toBe(0x82);
    const noncanonical = Buffer.concat([Buffer.from([0x30, 0x83, 0]), certificateDER.subarray(2)]);
    expect(() => convertCertificatePEMToCertificate(pem(noncanonical, 'CERTIFICATE'))).toThrow(
      'Certificate encoding does not match native representation'
    );
  });
});
