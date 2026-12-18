import { AsnParser } from '@peculiar/asn1-schema';
import { Certificate } from '@peculiar/asn1-x509';
import { fromBER, Null, Sequence } from 'asn1js';
import { createPublicKey, generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';

import {
  convertCertificatePEMToCertificate,
  convertCertificateToCertificatePEM,
  convertKeyPairPEMToKeyPair,
  convertKeyPairToPEM,
  convertPrivateKeyPEMToPrivateKey,
  convertPublicKeyPEMToPublicKey,
  generateCSR,
  generateKeyPair,
  generateSelfSignedCodeSigningCertificate,
  isMLDSA87Supported,
  signBufferMLDSA87AndVerify,
  signBufferRSASHA256AndVerify,
  validateSelfSignedCertificate,
} from '../main';
import type { KeyPair } from '../main';
import { createCertificate } from '../x509Generation';

const mlDSA87OID = '2.16.840.1.101.3.4.3.19';
const signatureByteLength = 4627;
const publicKeyByteLength = 2592;

const fixture = (name: string) => readFileSync(path.join(__dirname, 'fixtures', name), 'utf8');
const der = (pem: string) => Buffer.from(pem.replace(/-----[^\n]+-----|\s/g, ''), 'base64');
const certificatePEM = (bytes: Uint8Array | ArrayBuffer) =>
  `-----BEGIN CERTIFICATE-----\n${Buffer.from(bytes as Uint8Array).toString('base64')}\n-----END CERTIFICATE-----`;
const spki = (keyPair: KeyPair) => keyPair.publicKey.export({ type: 'spki', format: 'der' });

// The manifest that `mldsa87-manifest-signature.txt` was computed over. See fixtures/README.md.
const manifest = Buffer.from(
  '{"id":"0754dad0-d200-d634-113c-ef1f26106028","createdAt":"2021-11-23T00:57:14.437Z","runtimeVersion":"1"}'
);

const rsaPrivateKeyPEM = fixture('test-private-key.pem');
const rsaKeyPair = convertKeyPairPEMToKeyPair({
  privateKeyPEM: rsaPrivateKeyPEM,
  publicKeyPEM: createPublicKey(rsaPrivateKeyPEM)
    .export({ type: 'spki', format: 'pem' })
    .toString(),
});

function selfSigned(keyPair: KeyPair, commonName = 'ML-DSA-87 test') {
  return generateSelfSignedCodeSigningCertificate({
    keyPair,
    commonName,
    validityNotBefore: new Date('2020-01-01Z'),
    validityNotAfter: new Date('2040-01-01Z'),
  });
}

function fixtureKeyPair(): KeyPair {
  const privateKey = convertPrivateKeyPEMToPrivateKey(fixture('mldsa87-private-key.pem'));
  return { privateKey, publicKey: createPublicKey(privateKey) };
}

const supported = isMLDSA87Supported();
const describeSupported = supported ? describe : describe.skip;
const describeUnsupported = supported ? describe.skip : describe;

beforeEach(() => {
  jest.useFakeTimers({ now: new Date('2030-06-15T12:34:56Z') });
});
afterEach(() => jest.useRealTimers());

describeSupported('ML-DSA-87 keys', () => {
  it('generates ML-DSA-87 key pairs on request and keeps RSA as the default', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    expect(keyPair.publicKey.asymmetricKeyType).toBe('ml-dsa-87');
    expect(keyPair.privateKey.asymmetricKeyType).toBe('ml-dsa-87');
    expect(keyPair.publicKey.export({ format: 'jwk' })).toMatchObject({ alg: 'ML-DSA-87' });
    expect(generateKeyPair().publicKey.asymmetricKeyType).toBe('rsa');
    expect(generateKeyPair('rsa').publicKey.asymmetricKeyType).toBe('rsa');
    expect(() => generateKeyPair('ml-dsa-65' as never)).toThrow('rsa or ml-dsa-87');
  });

  it('round-trips key pairs through PKCS #8 and SPKI PEM', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const pem = convertKeyPairToPEM(keyPair);
    expect(pem.privateKeyPEM).toMatch(/^-----BEGIN PRIVATE KEY-----\n/);
    expect(pem.publicKeyPEM).toMatch(/^-----BEGIN PUBLIC KEY-----\n/);

    const parsed = convertKeyPairPEMToKeyPair(pem);
    expect(parsed.privateKey.asymmetricKeyType).toBe('ml-dsa-87');
    expect(spki(parsed)).toEqual(spki(keyPair));
    expect(createPublicKey(parsed.privateKey).export({ type: 'spki', format: 'der' })).toEqual(
      spki(keyPair)
    );
    expect(convertPublicKeyPEMToPublicKey(pem.publicKeyPEM).type).toBe('public');
  });

  it('rejects the other ML-DSA parameter sets', () => {
    for (const type of ['ml-dsa-44', 'ml-dsa-65'] as const) {
      const other = generateKeyPairSync(type);
      const privateKeyPEM = other.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
      const publicKeyPEM = other.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      expect(() => convertPrivateKeyPEMToPrivateKey(privateKeyPEM)).toThrow(
        'Expected an RSA key or an ML-DSA-87 key'
      );
      expect(() => convertPublicKeyPEMToPublicKey(publicKeyPEM)).toThrow(
        'Expected an RSA key or an ML-DSA-87 key'
      );
      expect(() => selfSigned(other)).toThrow('Expected an RSA key or an ML-DSA-87 key');
    }
  });

  it('rejects key pairs that mix algorithms', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    for (const mixed of [
      { publicKey: rsaKeyPair.publicKey, privateKey: keyPair.privateKey },
      { publicKey: keyPair.publicKey, privateKey: rsaKeyPair.privateKey },
    ]) {
      expect(() => convertKeyPairToPEM(mixed)).toThrow('same algorithm');
      expect(() => selfSigned(mixed)).toThrow('same algorithm');
    }
  });
});

describeSupported('ML-DSA-87 certificates', () => {
  it('generates a self-signed certificate keyed and signed with id-ml-dsa-87 and no parameters', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const certificate = selfSigned(keyPair);
    const pem = convertCertificateToCertificatePEM(certificate);
    const parsed = AsnParser.parse(der(pem), Certificate);

    for (const algorithm of [
      parsed.signatureAlgorithm,
      parsed.tbsCertificate.signature,
      parsed.tbsCertificate.subjectPublicKeyInfo.algorithm,
    ]) {
      expect(algorithm.algorithm).toBe(mlDSA87OID);
      expect(algorithm.parameters).toBeUndefined();
    }
    expect(parsed.signatureValue.byteLength).toBe(signatureByteLength);
    expect(parsed.tbsCertificate.subjectPublicKeyInfo.subjectPublicKey.byteLength).toBe(
      publicKeyByteLength
    );

    // OpenSSL, through Node, accepts the encoding and the self-signature.
    const native = new X509Certificate(pem);
    expect(native.publicKey.asymmetricKeyType).toBe('ml-dsa-87');
    expect(native.verify(native.publicKey)).toBe(true);
    expect(native.keyUsage).toEqual(['1.3.6.1.5.5.7.3.3']);

    expect(certificate.publicKey.export({ type: 'spki', format: 'der' })).toEqual(spki(keyPair));
    expect(certificate.validity).toEqual({
      notBefore: new Date('2020-01-01Z'),
      notAfter: new Date('2040-01-01Z'),
    });
    expect(() => validateSelfSignedCertificate(certificate, keyPair)).not.toThrow();
    expect(convertCertificateToCertificatePEM(convertCertificatePEMToCertificate(pem))).toBe(pem);
  });

  it('validates a certificate against its own key pair only', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const certificate = selfSigned(keyPair);
    expect(() => validateSelfSignedCertificate(certificate, generateKeyPair('ml-dsa-87'))).toThrow(
      'does not match key pair public key'
    );
    expect(() => validateSelfSignedCertificate(certificate, rsaKeyPair)).toThrow(
      'does not match key pair public key'
    );
    expect(() => validateSelfSignedCertificate(selfSigned(rsaKeyPair), keyPair)).toThrow(
      'does not match key pair public key'
    );
  });

  it('applies the validity and usage checks to ML-DSA-87 certificates', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const name = [{ name: 'commonName', value: 'ML-DSA-87 test' }];
    const base = {
      publicKey: keyPair.publicKey,
      signingKey: keyPair.privateKey,
      subject: name,
      issuer: name,
      notBefore: new Date('2020-01-01Z'),
      notAfter: new Date('2040-01-01Z'),
    };
    const keyUsage = { name: 'keyUsage', critical: true, digitalSignature: true };
    const extendedKeyUsage = { name: 'extKeyUsage', critical: true, codeSigning: true };

    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({ ...base, extensions: [keyUsage, extendedKeyUsage] }),
        keyPair
      )
    ).not.toThrow();
    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({ ...base, extensions: [extendedKeyUsage] }),
        keyPair
      )
    ).toThrow('Key Usage: Digital Signature not present');
    expect(() =>
      validateSelfSignedCertificate(createCertificate({ ...base, extensions: [keyUsage] }), keyPair)
    ).toThrow('Extended Key Usage: Code Signing not present');
    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({
          ...base,
          notAfter: new Date('2021-01-01Z'),
          extensions: [keyUsage, extendedKeyUsage],
        }),
        keyPair
      )
    ).toThrow('Certificate validity expired');
    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({
          ...base,
          issuer: [{ name: 'commonName', value: 'Someone else' }],
          extensions: [keyUsage, extendedKeyUsage],
        }),
        keyPair
      )
    ).toThrow('not self-signed');
  });

  it('rejects an ML-DSA-87 certificate with a critical extension that apps do not process', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const name = [{ name: 'commonName', value: 'ML-DSA-87 test' }];
    const base = {
      publicKey: keyPair.publicKey,
      signingKey: keyPair.privateKey,
      subject: name,
      issuer: name,
      notBefore: new Date('2020-01-01Z'),
      notAfter: new Date('2040-01-01Z'),
    };
    const usages = [
      { name: 'keyUsage', critical: true, digitalSignature: true },
      { name: 'extKeyUsage', critical: true, codeSigning: true },
    ];
    // An ASN.1 NULL as the value of an extension that nothing knows.
    const unknownExtension = { id: '1.2.3.4', value: Uint8Array.from([0x05, 0x00]) };

    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({
          ...base,
          extensions: [...usages, { ...unknownExtension, critical: true }],
        }),
        keyPair
      )
    ).toThrow(
      'Certificate has a critical extension that expo-updates does not process (1.2.3.4), so apps would reject it.'
    );
    expect(() =>
      validateSelfSignedCertificate(
        createCertificate({
          ...base,
          extensions: [
            ...usages,
            { ...unknownExtension, critical: false },
            { name: 'basicConstraints', critical: true, cA: true },
          ],
        }),
        keyPair
      )
    ).not.toThrow();
  });

  it('rejects certificates that mix RSA and ML-DSA-87', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const name = [{ name: 'commonName', value: 'Mixed' }];
    const validity = { notBefore: new Date('2020-01-01Z'), notAfter: new Date('2040-01-01Z') };
    expect(() =>
      createCertificate({
        publicKey: keyPair.publicKey,
        signingKey: rsaKeyPair.privateKey,
        subject: name,
        issuer: name,
        ...validity,
      })
    ).toThrow('Expected ML-DSA-87 certificate signature');
    expect(() =>
      createCertificate({
        publicKey: rsaKeyPair.publicKey,
        signingKey: keyPair.privateKey,
        subject: name,
        issuer: name,
        ...validity,
      })
    ).toThrow('Unsupported RSA signature algorithm');
  });

  it('rejects id-ml-dsa-87 algorithm identifiers that carry parameters', () => {
    const original = der(fixture('mldsa87-certificate.pem'));
    // [tbsCertificate, signatureAlgorithm, signatureValue]; the public key is the seventh
    // tbsCertificate field because the fixture has an explicit version.
    const paths: ((certificate: Sequence) => Sequence)[] = [
      (certificate) => certificate.valueBlock.value[1] as Sequence,
      (certificate) =>
        (certificate.valueBlock.value[0] as Sequence).valueBlock.value[2] as Sequence,
      (certificate) =>
        ((certificate.valueBlock.value[0] as Sequence).valueBlock.value[6] as Sequence).valueBlock
          .value[0] as Sequence,
    ];
    for (const algorithmAt of paths) {
      const certificate = fromBER(original).result as Sequence;
      algorithmAt(certificate).valueBlock.value.push(new Null());
      expect(() =>
        convertCertificatePEMToCertificate(certificatePEM(certificate.toBER(false)))
      ).toThrow('Invalid ML-DSA-87 algorithm parameters');
    }
  });

  it('reports a certificate whose signature was altered as invalid', () => {
    const bytes = der(fixture('mldsa87-certificate.pem'));
    bytes[bytes.length - 1]! ^= 1;
    const certificate = convertCertificatePEMToCertificate(certificatePEM(bytes));
    expect(() => validateSelfSignedCertificate(certificate, fixtureKeyPair())).toThrow(
      'Certificate signature not valid'
    );
  });
});

describeSupported('ML-DSA-87 signing', () => {
  it('signs the buffer itself and verifies it against the certificate', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const certificate = selfSigned(keyPair);
    const signature = Buffer.from(
      signBufferMLDSA87AndVerify(keyPair.privateKey, certificate, manifest),
      'base64'
    );
    expect(signature.byteLength).toBe(signatureByteLength);
    // Pure ML-DSA with an empty context string: no digest, no extra options.
    expect(verify(null, manifest, keyPair.publicKey, signature)).toBe(true);
    expect(
      verify(null, Buffer.concat([manifest, Buffer.from(' ')]), keyPair.publicKey, signature)
    ).toBe(false);
    expect(verify(null, manifest, generateKeyPair('ml-dsa-87').publicKey, signature)).toBe(false);

    // Signing is hedged, so a second signature differs and is equally valid.
    const second = Buffer.from(
      signBufferMLDSA87AndVerify(keyPair.privateKey, certificate, manifest),
      'base64'
    );
    expect(second.equals(signature)).toBe(false);
    expect(verify(null, manifest, keyPair.publicKey, second)).toBe(true);
  });

  it('refuses to sign for a certificate that holds a different key', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    expect(() =>
      signBufferMLDSA87AndVerify(
        keyPair.privateKey,
        selfSigned(generateKeyPair('ml-dsa-87')),
        manifest
      )
    ).toThrow('Signature generated with private key not valid for certificate');
  });

  it('keeps each signing function to its own algorithm', () => {
    const keyPair = generateKeyPair('ml-dsa-87');
    const certificate = selfSigned(keyPair);
    const rsaCertificate = selfSigned(rsaKeyPair);
    expect(() => signBufferRSASHA256AndVerify(keyPair.privateKey, certificate, manifest)).toThrow(
      'Expected an RSA key'
    );
    expect(() =>
      signBufferRSASHA256AndVerify(rsaKeyPair.privateKey, certificate, manifest)
    ).toThrow('Expected an RSA key');
    expect(() =>
      signBufferMLDSA87AndVerify(rsaKeyPair.privateKey, rsaCertificate, manifest)
    ).toThrow('Expected an ML-DSA-87 key');
    expect(() => signBufferMLDSA87AndVerify(keyPair.privateKey, rsaCertificate, manifest)).toThrow(
      'Expected an ML-DSA-87 key'
    );
    expect(() => signBufferMLDSA87AndVerify(keyPair.publicKey, certificate, manifest)).toThrow(
      'Expected a private key'
    );
  });

  it('keeps development certificates RSA-only', () => {
    expect(() => generateCSR(generateKeyPair('ml-dsa-87'), 'ML-DSA-87')).toThrow(
      'Expected an RSA key'
    );
  });
});

describeSupported('ML-DSA-87 material produced by OpenSSL', () => {
  it('reads the key and certificate and verifies the signature', () => {
    const keyPair = fixtureKeyPair();
    const certificate = convertCertificatePEMToCertificate(fixture('mldsa87-certificate.pem'));
    expect(certificate.publicKey.asymmetricKeyType).toBe('ml-dsa-87');
    expect(certificate.validity).toEqual({
      notBefore: new Date('2020-01-01Z'),
      notAfter: new Date('2040-01-01Z'),
    });
    expect(() => validateSelfSignedCertificate(certificate, keyPair)).not.toThrow();

    const signature = Buffer.from(fixture('mldsa87-manifest-signature.txt'), 'base64');
    expect(signature.byteLength).toBe(signatureByteLength);
    expect(verify(null, manifest, certificate.publicKey, signature)).toBe(true);

    // And the other direction: a signature from this package verifies against the same key.
    const ours = signBufferMLDSA87AndVerify(keyPair.privateKey, certificate, manifest);
    expect(verify(null, manifest, certificate.publicKey, Buffer.from(ours, 'base64'))).toBe(true);
  });

  it('preserves the certificate bytes through a PEM round trip', () => {
    const pem = fixture('mldsa87-certificate.pem');
    const certificate = convertCertificatePEMToCertificate(pem);
    expect(der(convertCertificateToCertificatePEM(certificate))).toEqual(der(pem));
  });
});

describeUnsupported('ML-DSA-87 on a runtime without it', () => {
  const upgrade = 'need Node.js 24.7.0 or later';

  it('says which Node.js version is needed instead of failing obscurely', () => {
    expect(() => generateKeyPair('ml-dsa-87')).toThrow(upgrade);
    expect(() => convertCertificatePEMToCertificate(fixture('mldsa87-certificate.pem'))).toThrow(
      upgrade
    );
    expect(() => convertPrivateKeyPEMToPrivateKey(fixture('mldsa87-private-key.pem'))).toThrow(
      upgrade
    );
  });

  it('leaves RSA working', () => {
    const certificate = selfSigned(rsaKeyPair);
    expect(() => validateSelfSignedCertificate(certificate, rsaKeyPair)).not.toThrow();
    expect(signBufferRSASHA256AndVerify(rsaKeyPair.privateKey, certificate, manifest)).toBeTruthy();
  });
});
