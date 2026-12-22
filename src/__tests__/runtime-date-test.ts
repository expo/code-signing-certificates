import { Time } from '@peculiar/asn1-x509';
import { Sequence, fromBER } from 'asn1js';
import * as crypto from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import * as asn1 from '../asn1';
import * as api from '../main';
import { getCertificateData } from '../x509';

const privateKey = crypto.createPrivateKey(
  readFileSync(path.join(__dirname, 'fixtures/test-private-key.pem'))
);
const keyPair = { privateKey, publicKey: crypto.createPublicKey(privateKey) };

function signedWithDate(original: string, invalid: string): Buffer {
  const der = new crypto.X509Certificate(
    readFileSync(path.join(__dirname, 'fixtures/valid-certificate.pem'))
  ).raw;
  const offset = der.indexOf(original);
  expect(offset).toBeGreaterThan(0);
  der.write(invalid, offset, 'ascii');
  const tbs = (fromBER(der).result as Sequence).valueBlock.value[0]!;
  const signature = crypto.sign('sha256', tbs.valueBeforeDecodeView, privateKey);
  signature.copy(der, der.length - signature.length);
  const native = new crypto.X509Certificate(der);
  expect(native.verify(keyPair.publicKey)).toBe(true);
  return der;
}

describe('runtime date compatibility boundaries', () => {
  test.each([
    ['notBefore', '200101000000Z', '201301000000Z'],
    ['notAfter', '400101000000Z', '001301000000Z'],
    ['notBefore', '200101000000Z', '200100000000Z'],
    ['notAfter', '400101000000Z', '000100000000Z'],
  ])(
    'rejects a correctly signed malformed %s (%s → %s) at construction',
    (_field, original, malformed) => {
      const der = signedWithDate(original!, malformed!);
      expect(() => new api.CodeSigningCertificate(der)).toThrow('Invalid certificate date');
    }
  );
  test.each(['0001', '0027', '0099', '0100'])('preserves the literal year %s', (year) => {
    const before = new Date(`${year}-01-01T00:00:00.000Z`);
    const after = new Date(`${year}-12-31T23:59:59.000Z`);
    const c = api.generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Date boundary',
      validityNotBefore: before,
      validityNotAfter: after,
    });
    expect(c.validity.notBefore.toISOString()).toBe(before.toISOString());
    expect(c.validity.notAfter.toISOString()).toBe(after.toISOString());
  });
  it('matches native whole-second interpretation of fractional GeneralizedTime', () => {
    const c = api.generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Fractional date',
      validityNotBefore: new Date('2050-01-01Z'),
      validityNotAfter: new Date('2100-01-01Z'),
    });
    const tbs = getCertificateData(c).parsed.tbsCertificate;
    tbs.validity.notBefore = new Time({ generalTime: new Date('2050-01-01T00:00:00.500Z') });
    const parsed = new api.CodeSigningCertificate(asn1.signedDER(tbs, privateKey));
    expect(parsed.validity.notBefore.toISOString()).toBe('2050-01-01T00:00:00.000Z');
  });
  it('rejects a certificate that expired in year 27 instead of interpreting it as 2027', () => {
    const c = api.generateSelfSignedCodeSigningCertificate({
      keyPair,
      commonName: 'Ancient expired',
      validityNotBefore: new Date('0001-01-01T00:00:00Z'),
      validityNotAfter: new Date('0027-01-01T00:00:00Z'),
    });
    expect(() => api.validateSelfSignedCertificate(c, keyPair)).toThrow(
      'Certificate validity expired'
    );
  });
});

// Older Node versions lack these getters. Restore their exact descriptors after each simulation.
function withDateGetter(
  property: 'validFromDate' | 'validToDate',
  value: Date | undefined,
  check: () => void
): void {
  const prototype = crypto.X509Certificate.prototype;
  const original = Object.getOwnPropertyDescriptor(prototype, property);
  Object.defineProperty(prototype, property, { configurable: true, get: () => value });
  try {
    check();
  } finally {
    if (original) Object.defineProperty(prototype, property, original);
    else Reflect.deleteProperty(prototype, property);
  }
}

test.each([
  ['validFromDate', '200101000000Z', '201301000000Z'],
  ['validToDate', '400101000000Z', '401301000000Z'],
] as const)(
  'rejects invalid time text even when %s returns a finite date',
  (getter, original, invalid) => {
    const der = signedWithDate(original, invalid);
    const native = new crypto.X509Certificate(der);
    expect(Date.parse(getter === 'validFromDate' ? native.validFrom : native.validTo)).toBeNaN();
    withDateGetter(getter, new Date('2030-01-01Z'), () => {
      expect(() => new api.CodeSigningCertificate(der)).toThrow('Invalid certificate date');
    });
  }
);

test.each(['0027-01-09', '1949-12-31', '2000-02-29', '2050-01-01', '9999-12-31'])(
  'legacy date getters preserve %s',
  (day) => {
    const start = new Date(day + 'T01:02:03Z');
    const end = new Date(day + 'T23:59:59Z');
    withDateGetter('validFromDate', undefined, () =>
      withDateGetter('validToDate', undefined, () => {
        const certificate = api.generateSelfSignedCodeSigningCertificate({
          keyPair,
          commonName: 'Legacy',
          validityNotBefore: start,
          validityNotAfter: end,
        });
        expect(certificate.validity).toEqual({ notBefore: start, notAfter: end });
      })
    );
  }
);
