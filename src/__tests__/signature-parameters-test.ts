import { CertificationRequest } from '@peculiar/asn1-csr';
import { AsnParser, AsnSerializer } from '@peculiar/asn1-schema';
import { AlgorithmIdentifier } from '@peculiar/asn1-x509';
import { Constructed, fromBER, Integer, Null, ObjectIdentifier, Sequence } from 'asn1js';
import { constants, createPrivateKey, sign, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { signatureParameters } from '../asn1';
import {
  convertCertificatePEMToCertificate,
  convertCertificateToCertificatePEM,
  convertCSRPEMToCSR,
  generateDevelopmentCertificateFromCSR,
} from '../main';

const algorithm = (value: string) =>
  new Sequence({ value: [new ObjectIdentifier({ value }), new Null()] });
const field = (tagNumber: number, value: Sequence | Integer) =>
  new Constructed({ idBlock: { tagClass: 3, tagNumber }, value: [value] });
const sha256 = field(0, algorithm('2.16.840.1.101.3.4.2.1'));
const pss = (...fields: Constructed[]) =>
  new AlgorithmIdentifier({
    algorithm: '1.2.840.113549.1.1.10',
    parameters: new Sequence({ value: fields }).toBER(false),
  });

describe('RSA-PSS signature parameters', () => {
  it('uses default MGF1-SHA1 and salt length 20 with an explicit SHA-256 message digest', () => {
    const expected = {
      hash: 'sha256',
      mgfHash: 'sha1',
      saltLength: 20,
      padding: constants.RSA_PKCS1_PSS_PADDING,
    };
    expect(signatureParameters(pss(sha256))).toEqual(expected);
    expect(signatureParameters(pss(sha256, field(3, new Integer({ value: 1 }))))).toEqual(expected);
  });
  it('distinguishes absent parameters from an invalid encoding', () => {
    const id = pss();
    delete id.parameters;
    expect(() => signatureParameters(id)).toThrow('Unsupported RSA-PSS signature hash');
    id.parameters = new Null().toBER(false);
    expect(() => signatureParameters(id)).toThrow('Invalid RSA-PSS parameters');
  });
  test.each([
    ['implicit SHA-1', pss(), 'Unsupported RSA-PSS signature hash'],
    [
      'SHA-384',
      pss(field(0, algorithm('2.16.840.1.101.3.4.2.2'))),
      'Unsupported RSA-PSS signature hash',
    ],
    ['unknown digest', pss(field(0, algorithm('1.2.3.4'))), 'Unsupported signature hash algorithm'],
    ['duplicate digest', pss(sha256, sha256), 'Invalid RSA-PSS parameter'],
    [
      'unknown field',
      pss(sha256, field(4, new Integer({ value: 1 }))),
      'Invalid RSA-PSS parameter',
    ],
    [
      'unsupported MGF',
      pss(sha256, field(1, algorithm('1.2.3.4'))),
      'Unsupported RSA-PSS mask generation',
    ],
    [
      'negative salt length',
      pss(sha256, field(2, new Integer({ value: -1 }))),
      'Invalid RSA-PSS integer parameter',
    ],
    [
      'incorrect trailer',
      pss(sha256, field(3, new Integer({ value: 2 }))),
      'Unsupported RSA-PSS trailer',
    ],
  ] as const)('rejects %s', (_case, id, diagnostic) => {
    expect(() => signatureParameters(id)).toThrow(diagnostic);
  });
});

describe('RSA-PSS CSR proof of possession', () => {
  const fixture = (name: string) => readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
  const der = (pem: string) => Buffer.from(pem.replace(/-----[^\n]+-----|\s/g, ''), 'base64');
  const pem = (bytes: ArrayBuffer | Buffer) =>
    `-----BEGIN CERTIFICATE REQUEST-----\n${Buffer.from(new Uint8Array(bytes)).toString('base64')}\n-----END CERTIFICATE REQUEST-----`;
  const mgf1 = (hash: string) =>
    field(
      1,
      new Sequence({
        value: [new ObjectIdentifier({ value: '1.2.840.113549.1.1.8' }), algorithm(hash)],
      })
    );
  const salt = (length: number) => field(2, new Integer({ value: length }));
  const sha1OID = '1.3.14.3.2.26';
  const sha256OID = '2.16.840.1.101.3.4.2.1';
  const sha384OID = '2.16.840.1.101.3.4.2.2';
  const md5OID = '1.2.840.113549.2.5';
  const requesterKey = createPrivateKey(fixture('test-private-key.pem'));

  // Node selects the MGF1 hash from the key. Restrict the fixture key to the signing parameters.
  function restrictedKey(parameters: AlgorithmIdentifier): ReturnType<typeof createPrivateKey> {
    const key = fromBER(requesterKey.export({ type: 'pkcs8', format: 'der' })).result as Sequence;
    key.valueBlock.value[1] = fromBER(AsnSerializer.serialize(parameters)).result;
    return createPrivateKey({ key: Buffer.from(key.toBER(false)), format: 'der', type: 'pkcs8' });
  }

  // Sign the fixture's request content with one parameter set and declare another.
  function request(declared: AlgorithmIdentifier, signedWith = declared, saltLength = 32): string {
    const csr = AsnParser.parse(der(fixture('historical-csr.pem')), CertificationRequest);
    csr.signatureAlgorithm = declared;
    const signature = sign('sha256', Buffer.from(csr.certificationRequestInfoRaw!), {
      key: restrictedKey(signedWith),
      padding: constants.RSA_PKCS1_PSS_PADDING,
      saltLength,
    });
    csr.signature = Uint8Array.from(signature).buffer;
    return pem(AsnSerializer.serialize(csr));
  }

  const issue = (csrPEM: string) =>
    generateDevelopmentCertificateFromCSR(
      createPrivateKey(fixture('other-private-key.pem')),
      convertCertificatePEMToCertificate(fixture('other-issuer-certificate.pem')),
      convertCSRPEMToCSR(csrPEM),
      'project',
      '@example/scope'
    );

  test.each([
    ['omitted MGF1-SHA1 and salt length 20 defaults', pss(sha256), 20],
    ['explicit MGF1-SHA1 and salt length 0', pss(sha256, mgf1(sha1OID), salt(0)), 0],
    // A 2048-bit key leaves 256 - 32 - 2 bytes for the salt.
    ['the longest salt the key allows', pss(sha256, mgf1(sha256OID), salt(222)), 222],
  ])('issues from a CSR signed with %s', (_case, parameters, saltLength) => {
    const issued = new X509Certificate(
      convertCertificateToCertificatePEM(issue(request(parameters, parameters, saltLength)))
    );
    expect(
      issued.publicKey.equals(new X509Certificate(fixture('valid-certificate.pem')).publicKey)
    ).toBe(true);
    expect(issued.subject).toContain('CN=Historical CSR');
  });

  const signedWith = pss(sha256, mgf1(sha256OID), salt(32));
  test.each([
    ['a different MGF1 hash', pss(sha256, mgf1(sha384OID), salt(32))],
    ['the default MGF1 hash', pss(sha256, salt(32))],
    ['a different salt length', pss(sha256, mgf1(sha256OID), salt(20))],
    ['MGF1-MD5, which OpenSSL does not provide', pss(sha256, mgf1(md5OID), salt(32))],
    ['a salt one byte longer than the key allows', pss(sha256, mgf1(sha256OID), salt(223))],
    ['a salt length OpenSSL refuses to configure', pss(sha256, mgf1(sha256OID), salt(999999))],
  ])('imports but refuses to issue when the CSR declares %s', (_case, declared) => {
    const csrPEM = request(declared, signedWith);
    expect(() => convertCSRPEMToCSR(csrPEM)).not.toThrow();
    expect(() => issue(csrPEM)).toThrow('CSR not self-signed');
  });

  it('refuses to issue from an independent MGF1-SHA384 CSR with a changed signature', () => {
    const bytes = der(fixture('pss-mgf384-csr.pem'));
    expect(() => issue(pem(bytes))).not.toThrow();
    bytes[bytes.length - 1] = bytes[bytes.length - 1]! ^ 1;
    expect(() => issue(pem(bytes))).toThrow('CSR not self-signed');
  });
});
