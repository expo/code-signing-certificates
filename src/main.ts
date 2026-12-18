import * as asn1X509 from '@peculiar/asn1-x509';
import assert from 'assert';
import * as crypto from 'crypto';

import * as asn1 from './asn1';
import * as x509 from './x509';
import * as x509Generation from './x509Generation';

export { CodeSigningCertificate } from './x509';
export type { CertificateSigningRequest } from './x509';

/**
 * Key algorithms that code signing certificates can use.
 * - `rsa`: RSA, signing with RSASSA-PKCS1-v1_5 and SHA-256.
 * - `ml-dsa-87`: ML-DSA-87 (FIPS 204), a post-quantum algorithm. Needs Node.js 24.7.0 or later.
 */
export type KeyAlgorithm = 'rsa' | 'ml-dsa-87';

export type KeyPair = { publicKey: crypto.KeyObject; privateKey: crypto.KeyObject };
export type RSAKeyPair = KeyPair;

/**
 * Whether the current Node.js runtime supports ML-DSA-87 keys and certificates.
 * @returns true on Node.js 24.7.0 and later
 */
export function isMLDSA87Supported(): boolean {
  return asn1.isMLDSA87Supported();
}

function requireRSAKey(key: crypto.KeyObject, role: 'public' | 'private'): void {
  assert(key instanceof crypto.KeyObject && key.type === role, `Expected a ${role} key`);
  assert(key.asymmetricKeyType === 'rsa', 'Expected an RSA key');
}

function requireMLDSA87Key(key: crypto.KeyObject, role: 'public' | 'private'): void {
  assert(key instanceof crypto.KeyObject && key.type === role, `Expected a ${role} key`);
  assert(key.asymmetricKeyType === 'ml-dsa-87', 'Expected an ML-DSA-87 key');
}

function requireKey(key: crypto.KeyObject, role: 'public' | 'private'): KeyAlgorithm {
  assert(key instanceof crypto.KeyObject && key.type === role, `Expected a ${role} key`);
  const algorithm = key.asymmetricKeyType;
  assert(
    algorithm === 'rsa' || algorithm === 'ml-dsa-87',
    'Expected an RSA key or an ML-DSA-87 key'
  );
  return algorithm;
}

function requireKeyPair(keyPair: KeyPair): KeyAlgorithm {
  const algorithm = requireKey(keyPair.publicKey, 'public');
  assert(
    requireKey(keyPair.privateKey, 'private') === algorithm,
    'Expected a public key and a private key of the same algorithm'
  );
  return algorithm;
}

function requireRSAKeyPair(keyPair: KeyPair): void {
  requireRSAKey(keyPair.publicKey, 'public');
  requireRSAKey(keyPair.privateKey, 'private');
}

function createKeyFromPEM(pem: string, role: 'public' | 'private'): crypto.KeyObject {
  const normalizedPEM = normalizeKeyPEM(pem);
  // Older runtimes either fail on ML-DSA keys with an opaque OpenSSL error or load them as a key
  // of unknown type. Name the real cause before either can happen.
  if (asn1.isMLDSA87KeyPEM(normalizedPEM, role)) asn1.assertMLDSA87Supported();
  return role === 'public'
    ? crypto.createPublicKey(normalizedPEM)
    : crypto.createPrivateKey(normalizedPEM);
}

function normalizeKeyPEM(pem: string): string {
  return pem
    .split(/(?<=-----)\s+|\s+(?=-----)|\r\n|\r|\n/)
    .map((line) => line.trim())
    .join('\n');
}

const codeSigningExtensions = [
  { name: 'keyUsage', critical: true, digitalSignature: true },
  { name: 'extKeyUsage', critical: true, codeSigning: true },
];

/**
 * Custom X.509 extension that stores information about the Expo project that a code signing certificate is valid for.
 * Used to prevent spoofing of scoping identifiers in Expo Go.
 *
 * Note: Generated with oidgen script. Resides in the Microsoft OID space. Could apply for Expo space but would take time: https://pen.iana.org/pen/PenApplication.page
 */
export const expoProjectInformationOID =
  '1.2.840.113556.1.8000.2554.43437.254.128.102.157.7894389.20439.2.1';

/**
 * Generate a public and private key pair.
 * @param algorithm key algorithm. Defaults to RSA (2048-bit). `ml-dsa-87` needs Node.js 24.7.0 or later.
 * @returns key pair
 */
export function generateKeyPair(algorithm: KeyAlgorithm = 'rsa'): KeyPair {
  if (algorithm === 'ml-dsa-87') {
    asn1.assertMLDSA87Supported();
    return crypto.generateKeyPairSync('ml-dsa-87');
  }
  assert(algorithm === 'rsa', 'Expected the key algorithm to be rsa or ml-dsa-87');
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048, publicExponent: 0x10001 });
}

/**
 * Convert a key pair generated using {@link generateKeyPair} to PEM strings.
 * RSA private keys are encoded as PKCS #1 and ML-DSA-87 private keys as PKCS #8.
 * @param keyPair key pair
 * @returns PEM formatted key pair
 */
export function convertKeyPairToPEM(keyPair: KeyPair): {
  privateKeyPEM: string;
  publicKeyPEM: string;
} {
  const algorithm = requireKeyPair(keyPair);
  return {
    privateKeyPEM: keyPair.privateKey
      .export({ type: algorithm === 'rsa' ? 'pkcs1' : 'pkcs8', format: 'pem' })
      .toString(),
    publicKeyPEM: keyPair.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
  };
}

/**
 * Convert a X.509 certificate generated using {@link generateSelfSignedCodeSigningCertificate} to a PEM string.
 * @param certificate X.509 certificate
 * @returns
 */
export function convertCertificateToCertificatePEM(
  certificate: x509.CodeSigningCertificate
): string {
  return x509.certificateToPEM(certificate);
}

/**
 * Convert a PEM-formatted RSA or ML-DSA-87 key pair to a key pair for use with this library.
 * @param keyPair PEM-formatted private key and public key
 * @returns key pair
 */
export function convertKeyPairPEMToKeyPair({
  privateKeyPEM,
  publicKeyPEM,
}: {
  privateKeyPEM: string;
  publicKeyPEM: string;
}): KeyPair {
  return {
    privateKey: convertPrivateKeyPEMToPrivateKey(privateKeyPEM),
    publicKey: convertPublicKeyPEMToPublicKey(publicKeyPEM),
  };
}

/**
 * Convert a PEM-formatted RSA or ML-DSA-87 public key to a public key for use with this library.
 * @param publicKeyPEM PEM formatted public key
 * @returns public key
 */
export function convertPublicKeyPEMToPublicKey(publicKeyPEM: string): crypto.KeyObject {
  const label = publicKeyPEM.match(/-----BEGIN ([^-]+)-----/)?.[1];
  assert(label === 'PUBLIC KEY' || label === 'RSA PUBLIC KEY', 'Expected a public key PEM');
  const key = createKeyFromPEM(publicKeyPEM, 'public');
  requireKey(key, 'public');
  return key;
}

/**
 * Convert a PEM-formatted RSA or ML-DSA-87 private key to a private key for use with this library.
 * @param privateKeyPEM PEM formatted private key
 * @returns private key
 */
export function convertPrivateKeyPEMToPrivateKey(privateKeyPEM: string): crypto.KeyObject {
  const label = privateKeyPEM.match(/-----BEGIN ([^-]+)-----/)?.[1];
  assert(label === 'PRIVATE KEY' || label === 'RSA PRIVATE KEY', 'Expected a private key PEM');
  const key = createKeyFromPEM(privateKeyPEM, 'private');
  requireKey(key, 'private');
  return key;
}

/**
 * Convert a PEM-formatted X.509 certificate to a certificate for use with this library.
 * @param certificatePEM PEM formatted X.509 certificate
 * @returns  X.509 Certificate
 */
export function convertCertificatePEMToCertificate(
  certificatePEM: string
): x509.CodeSigningCertificate {
  return x509.parseCertificate(certificatePEM);
}

/**
 * Convert a CSR to PEM-formatted X.509 CSR
 * @param csr CSR
 * @returns X.509 CSR
 */
export function convertCSRToCSRPEM(csr: x509.CertificateSigningRequest): string {
  return x509.csrToPEM(csr);
}

/**
 * Convert a PEM-formatted X.509 CSR to a CSR
 * @param CSRPEM PEM-formatted X.509 CSR
 * @returns CSR
 */
export function convertCSRPEMToCSR(CSRPEM: string): x509.CertificateSigningRequest {
  return x509.parseCSR(CSRPEM);
}

type GenerateParameters = {
  /**
   * Public/private key pair generated via {@link generateKeyPair}.
   * The certificate is signed with the algorithm of this key pair.
   */
  keyPair: KeyPair;

  /**
   * Certificate validity range start.
   */
  validityNotBefore: Date;

  /**
   * Certificate validity range end.
   */
  validityNotAfter: Date;

  /**
   * CN issuer and subject Distinguished Name (DN).
   * Used for both issuer and subject in the case of self-signed certificates.
   */
  commonName: string;
};

/**
 * Generate a self-signed (root) code-signing certificate valid for use with expo-updates.
 *
 * @returns CodeSigningCertificate valid for expo-updates code signing
 */
export function generateSelfSignedCodeSigningCertificate({
  keyPair: { publicKey, privateKey },
  validityNotBefore,
  validityNotAfter,
  commonName,
}: GenerateParameters): x509.CodeSigningCertificate {
  requireKeyPair({ publicKey, privateKey });
  assert(
    validityNotAfter > validityNotBefore,
    'validityNotAfter must be later than validityNotBefore'
  );
  const name = [{ name: 'commonName', value: commonName }];
  return x509Generation.createCertificate({
    publicKey,
    signingKey: privateKey,
    subject: name,
    issuer: name,
    notBefore: validityNotBefore,
    notAfter: validityNotAfter,
    extensions: codeSigningExtensions,
  });
}

function arePublicKeysEqual(key1: crypto.KeyObject, key2: crypto.KeyObject): boolean {
  return key1
    .export({ type: 'spki', format: 'der' })
    .equals(key2.export({ type: 'spki', format: 'der' }));
}

/**
 * Validate that a certificate and corresponding key pair can be used for expo-updates code signing.
 * @param certificate X.509 certificate
 * @param keyPair RSA or ML-DSA-87 key pair
 */
// Key usage, extended key usage, basic constraints and the Expo project information.
const mldsa87ProcessedCriticalExtensionOIDs: ReadonlySet<string> = new Set([
  asn1.keyUsageOID,
  asn1.extendedKeyUsageOID,
  '2.5.29.19',
  expoProjectInformationOID,
]);

export function validateSelfSignedCertificate(
  certificate: x509.CodeSigningCertificate,
  keyPair: KeyPair
): void {
  if (!x509.isCertificateSelfIssued(certificate)) {
    throw new Error(
      'Certificate issuer hash does not match subject hash, indicating certificate is not self-signed.'
    );
  }

  const now = new Date();
  if (certificate.validity.notBefore > now || certificate.validity.notAfter < now) {
    throw new Error('Certificate validity expired');
  }

  if (!x509.hasKeyUsage(certificate, asn1X509.KeyUsageFlags.digitalSignature)) {
    throw new Error('X509v3 Key Usage: Digital Signature not present');
  }
  if (!x509.hasExtendedKeyUsage(certificate, asn1X509.id_kp_codeSigning)) {
    throw new Error('X509v3 Extended Key Usage: Code Signing not present');
  }
  if (certificate.publicKey.asymmetricKeyType === 'ml-dsa-87') {
    // expo-updates checks an ML-DSA-87 certificate itself, and as RFC 5280 requires, it rejects a
    // critical extension that it does not process. The same rule applies here, so that a
    // certificate that apps would reject cannot be used to sign updates.
    const unprocessedOIDs = x509
      .criticalExtensionOIDs(certificate)
      .filter((oid) => !mldsa87ProcessedCriticalExtensionOIDs.has(oid));
    if (unprocessedOIDs.length > 0) {
      throw new Error(
        `Certificate has a critical extension that expo-updates does not process (${unprocessedOIDs.join(', ')}), so apps would reject it. Generate the certificate without that extension, or without marking it critical.`
      );
    }
  }
  const isValid = x509.verifyCertificateSelfSignature(certificate);
  if (!isValid) {
    throw new Error('Certificate signature not valid');
  }

  requireKeyPair(keyPair);
  requireKey(certificate.publicKey, 'public');
  const certificatePublicKey = certificate.publicKey;
  if (!arePublicKeysEqual(certificatePublicKey, keyPair.publicKey)) {
    throw new Error('Certificate pubic key does not match key pair public key');
  }

  if (!arePublicKeysEqual(crypto.createPublicKey(keyPair.privateKey), keyPair.publicKey)) {
    throw new Error('keyPair key mismatch');
  }
}

/**
 * Sign a SHA-256 hash of the provided string with an RSA private key and verify that the signature
 * is valid for the RSA public key in the certificate. The verification part is most useful for
 * debugging, so while this may be used in server implementation for expo-updates code signing,
 * a similar method without verification can be created for efficiency for use in production.
 *
 * @param privateKey RSA private key
 * @param certificate X.509 certificate
 * @param bufferToSign buffer to hash, generate a signature for, and verify
 * @returns base64-encoded RSA signature
 */
export function signBufferRSASHA256AndVerify(
  privateKey: crypto.KeyObject,
  certificate: x509.CodeSigningCertificate,
  bufferToSign: Buffer
): string {
  requireRSAKey(privateKey, 'private');
  requireRSAKey(certificate.publicKey, 'public');
  const digestSignature = crypto.sign('sha256', bufferToSign, {
    key: privateKey,
    padding: crypto.constants.RSA_PKCS1_PADDING,
  });
  const isValidSignature = crypto.verify(
    'sha256',
    bufferToSign,
    {
      key: certificate.publicKey,
      padding: crypto.constants.RSA_PKCS1_PADDING,
    },
    digestSignature
  );

  if (!isValidSignature) {
    throw new Error('Signature generated with private key not valid for certificate');
  }

  return digestSignature.toString('base64');
}

/**
 * Sign the provided buffer with an ML-DSA-87 private key and verify that the signature is valid
 * for the ML-DSA-87 public key in the certificate.
 *
 * This is pure ML-DSA as specified in FIPS 204: the buffer itself is the message (it is not
 * hashed first) and the context string is empty. Signing is hedged, so signing the same buffer
 * twice gives two different signatures, both valid. Needs Node.js 24.7.0 or later.
 *
 * @param privateKey ML-DSA-87 private key
 * @param certificate X.509 certificate with an ML-DSA-87 public key
 * @param bufferToSign buffer to generate a signature for, and verify
 * @returns base64-encoded ML-DSA-87 signature
 */
export function signBufferMLDSA87AndVerify(
  privateKey: crypto.KeyObject,
  certificate: x509.CodeSigningCertificate,
  bufferToSign: Buffer
): string {
  requireMLDSA87Key(privateKey, 'private');
  requireMLDSA87Key(certificate.publicKey, 'public');
  const signature = crypto.sign(null, bufferToSign, privateKey);
  const isValidSignature = crypto.verify(null, bufferToSign, certificate.publicKey, signature);

  if (!isValidSignature) {
    throw new Error('Signature generated with private key not valid for certificate');
  }

  return signature.toString('base64');
}

/**
 * Generate a self-signed CSR for a given key pair. Most commonly used with {@link generateDevelopmentCertificateFromCSR}.
 * Development certificates support RSA only.
 * @param keyPair RSA key pair
 * @param commonName commonName attribute of the subject of the resulting certificate (human readable name of the certificate)
 * @returns CSR
 */
export function generateCSR(
  keyPair: RSAKeyPair,
  commonName: string
): x509.CertificateSigningRequest {
  requireRSAKeyPair(keyPair);
  return x509Generation.createCSR(keyPair, commonName);
}

/**
 * For use by a server to generate a development certificate (good for 30 days) for a particular
 * appId and scopeKey (Expo project manifest fields verified by the client during certificate validation).
 *
 * Note that this function assumes the issuer is trusted, and that the user that created the CSR and issued
 * the request has permission to sign manifests for the appId and scopeKey. This constraint must be
 * verified on the server before calling this method.
 *
 * @param issuerPrivateKey private key to sign the resulting certificate with
 * @param issuerCertificate parent certificate (should be a CA) of the resulting certificate
 * @param csr certificate signing request containing the user's public key
 * @param appId app ID (UUID) of the app that the resulting certificate will sign the development manifest for
 * @param scopeKey scope key of the app that the resuting certificate will sign the development manifest for
 * @returns certificate to use to sign development manifests
 */
export function generateDevelopmentCertificateFromCSR(
  issuerPrivateKey: crypto.KeyObject,
  issuerCertificate: x509.CodeSigningCertificate,
  csr: x509.CertificateSigningRequest,
  appId: string,
  scopeKey: string
): x509.CodeSigningCertificate {
  assert(x509.verifyCSR(csr), 'CSR not self-signed');
  const request = x509.getCSRData(csr).parsed.certificationRequestInfo;
  const publicKey = asn1.publicKeyFromSPKI(request.subjectPKInfo);
  requireRSAKey(issuerPrivateKey, 'private');

  // Preserve the existing local calendar arithmetic, including month overflow.
  const notBefore = new Date();
  notBefore.setDate(notBefore.getDate() - 1);
  const notAfter = new Date();
  notAfter.setDate(notBefore.getDate() + 30);

  return x509Generation.createCertificate({
    publicKey,
    signingKey: issuerPrivateKey,
    subject: request.subject,
    issuer: x509.getCertificateData(issuerCertificate).parsed.tbsCertificate.subject,
    notBefore,
    notAfter,
    extensions: [
      ...codeSigningExtensions,
      { id: expoProjectInformationOID, value: `${appId},${scopeKey}` },
    ],
  });
}
