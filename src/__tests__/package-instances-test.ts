import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import * as api from '../main';

let other: typeof api;
jest.isolateModules(() => {
  other = jest.requireActual<typeof api>('../main');
});

const keys = api.convertPrivateKeyPEMToPrivateKey(
  readFileSync(path.join(__dirname, 'fixtures/test-private-key.pem'), 'utf8')
);
const keyPair = { privateKey: keys, publicKey: crypto.createPublicKey(keys) };

// Both directions matter: each copy owns its own classes and private state.
describe.each([
  ['first to second', () => [api, other] as const],
  ['second to first', () => [other, api] as const],
])('objects shared between package instances: %s', (_name, implementations) => {
  it('exports, validates, signs, and issues using foreign certificates and CSRs', () => {
    const [source, receiver] = implementations();
    expect(source.CodeSigningCertificate).not.toBe(receiver.CodeSigningCertificate);
    const certificate = source.generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Cross-instance issuer',
      validityNotBefore: new Date('2020-01-01Z'),
      validityNotAfter: new Date('2100-01-01Z'),
    });
    const csr = source.generateCSR(keyPair, 'Cross-instance requester');
    const certificatePEM = source.convertCertificateToCertificatePEM(certificate);
    const csrPEM = source.convertCSRToCSRPEM(csr);
    expect(receiver.convertCertificateToCertificatePEM(certificate)).toBe(certificatePEM);
    expect(receiver.convertCSRToCSRPEM(csr)).toBe(csrPEM);
    receiver.validateSelfSignedCertificate(certificate, keyPair);
    const message = Buffer.from('Cross-instance signing\0');
    expect(receiver.signBufferRSASHA256AndVerify(keys, certificate, message)).toBe(
      source.signBufferRSASHA256AndVerify(keys, certificate, message)
    );
    const symbol = Symbol.for('@expo/code-signing-certificates/csr/der/v1');
    const exportDER = Reflect.get(csr, symbol) as () => Buffer;
    const readCSR = jest.fn(() => exportDER.call(csr));
    Object.defineProperty(csr, symbol, { value: readCSR });
    const issued = receiver.generateDevelopmentCertificateFromCSR(
      keys,
      certificate,
      csr,
      'authorized-project',
      '@authorized/scope'
    );
    expect(readCSR).toHaveBeenCalledTimes(1);
    const native = new crypto.X509Certificate(receiver.convertCertificateToCertificatePEM(issued));
    expect(native.verify(keyPair.publicKey)).toBe(true);
    expect(native.subject).toBe('CN=Cross-instance requester');
    expect(source.convertCertificateToCertificatePEM(certificate)).toBe(certificatePEM);
    expect(source.convertCSRToCSRPEM(csr)).toBe(csrPEM);
  });

  it('reads a foreign certificate once per call and never through its public getters', () => {
    const [source, receiver] = implementations();
    const certificate = source.generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Single snapshot',
      validityNotBefore: new Date('2020-01-01Z'),
      validityNotAfter: new Date('2100-01-01Z'),
    });
    const csr = receiver.generateCSR(keyPair, 'Single snapshot requester');
    // Count reads through wrappers that return the certificate's own unchanged values.
    const symbol = Symbol.for('@expo/code-signing-certificates/certificate/der/v1');
    const exportDER = Reflect.get(certificate, symbol) as () => Buffer;
    const readDER = jest.fn(() => exportDER.call(certificate));
    Object.defineProperty(certificate, symbol, { value: readDER });
    const readGetter = jest.fn((property: 'publicKey' | 'validity'): unknown =>
      Reflect.get(source.CodeSigningCertificate.prototype, property, certificate)
    );
    for (const property of ['publicKey', 'validity'] as const) {
      Object.defineProperty(certificate, property, { get: () => readGetter(property) });
    }

    const message = Buffer.from('Single snapshot');
    const operations = [
      () => receiver.validateSelfSignedCertificate(certificate, keyPair),
      () => receiver.signBufferRSASHA256AndVerify(keys, certificate, message),
      () => receiver.generateDevelopmentCertificateFromCSR(keys, certificate, csr, 'app', 'scope'),
      () => receiver.convertCertificateToCertificatePEM(certificate),
    ];
    for (const operation of operations) {
      readDER.mockClear();
      operation();
      expect(readDER).toHaveBeenCalledTimes(1);
    }
    // The source copy owns the certificate and needs no transfer.
    readDER.mockClear();
    source.validateSelfSignedCertificate(certificate, keyPair);
    source.signBufferRSASHA256AndVerify(keys, certificate, message);
    expect(readDER).not.toHaveBeenCalled();
    expect(readGetter).not.toHaveBeenCalled();
    expect(certificate.publicKey.equals(keyPair.publicKey)).toBe(true);
    expect(readGetter).toHaveBeenCalledTimes(1);
  });

  it('copies exported bytes and revalidates transferred certificate and CSR encodings', () => {
    const [source, receiver] = implementations();
    const certificate = source.convertCertificatePEMToCertificate(
      readFileSync(path.join(__dirname, 'fixtures/valid-certificate.pem'), 'utf8')
    );
    const csr = source.generateCSR(keyPair, 'Transfer isolation');
    const cases = [
      {
        object: certificate,
        symbol: Symbol.for('@expo/code-signing-certificates/certificate/der/v1'),
        exportPEM: () => source.convertCertificateToCertificatePEM(certificate),
        receive: () => receiver.convertCertificateToCertificatePEM(certificate),
      },
      {
        object: csr,
        symbol: Symbol.for('@expo/code-signing-certificates/csr/der/v1'),
        exportPEM: () => source.convertCSRToCSRPEM(csr),
        receive: () => receiver.convertCSRToCSRPEM(csr),
      },
    ];
    for (const entry of cases) {
      const originalPEM = entry.exportPEM();
      const exportDER = Reflect.get(entry.object, entry.symbol) as () => Buffer;
      const originalDER = exportDER.call(entry.object);
      const copiedDER = exportDER.call(entry.object);
      copiedDER.fill(0);
      expect(entry.exportPEM()).toBe(originalPEM);
      expect(entry.receive()).toBe(originalPEM);

      Object.defineProperty(entry.object, entry.symbol, {
        value: () => Buffer.concat([originalDER, Buffer.from([0])]),
      });
      expect(entry.receive).toThrow('Trailing ASN.1 data');
      expect(entry.exportPEM()).toBe(originalPEM);
    }
  });

  it('still rejects a foreign CSR with a tampered signature', () => {
    const [source, receiver] = implementations();
    const certificate = source.convertCertificatePEMToCertificate(
      readFileSync(path.join(__dirname, 'fixtures/valid-certificate.pem'), 'utf8')
    );
    const csr = source.convertCSRPEMToCSR(
      readFileSync(path.join(__dirname, 'fixtures/tampered-csr.pem'), 'utf8')
    );
    expect(() =>
      receiver.generateDevelopmentCertificateFromCSR(
        keys,
        certificate,
        csr,
        'authorized-project',
        '@authorized/scope'
      )
    ).toThrow('CSR not self-signed');
  });
});
