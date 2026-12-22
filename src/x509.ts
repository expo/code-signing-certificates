import * as asn1CSR from '@peculiar/asn1-csr';
import * as asn1X509 from '@peculiar/asn1-x509';
import assert from 'node:assert';
import * as crypto from 'node:crypto';

import * as asn1 from './asn1';

type Validity = { notBefore: Date; notAfter: Date };
type CertificateData = {
  native: crypto.X509Certificate;
  parsed: asn1X509.Certificate;
  der: Buffer;
  validity: Validity;
};
type CSRData = {
  parsed: asn1CSR.CertificationRequest;
  der: Buffer;
  publicKey: crypto.KeyObject;
};
const certificates = new WeakMap<CodeSigningCertificate, CertificateData>();
const requests = new WeakMap<CertificateSigningRequest, CSRData>();
// Versioned symbols let independent package copies exchange bytes, never parsed state.
const certificateDER = Symbol.for('@expo/code-signing-certificates/certificate/der/v1');
const csrDER = Symbol.for('@expo/code-signing-certificates/csr/der/v1');

function certificateDate(text: string): Date {
  // Some Node 22 builds return arbitrary finite Date objects for malformed times.
  // The OpenSSL text getters consistently report invalid times on those builds.
  const parsed = new Date(text);
  const year = Number(text.trim().split(/\s+/).at(-2));
  assert(Number.isFinite(parsed.getTime()) && Number.isInteger(year), 'Invalid certificate date');
  // Date.parse interprets years below 100 relative to 1900 or 2000.
  parsed.setUTCFullYear(year);
  parsed.setUTCMilliseconds(0);
  return parsed;
}

function copyValidity({ notBefore, notAfter }: Validity): Validity {
  return { notBefore: new Date(notBefore), notAfter: new Date(notAfter) };
}

export class CodeSigningCertificate {
  readonly #data: CertificateData;

  constructor(pemOrDER: string | Uint8Array) {
    const der =
      typeof pemOrDER === 'string'
        ? asn1.decodePEM(pemOrDER, ['CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE'])
        : Buffer.from(pemOrDER);
    const { parsed } = asn1.parseSignedASN(der, 'certificate', asn1X509.Certificate);
    const inner = asn1.signatureParameters(parsed.tbsCertificate.signature);
    const outer = asn1.signatureParameters(parsed.signatureAlgorithm);
    if (JSON.stringify(inner) !== JSON.stringify(outer))
      throw new Error('Certificate signature algorithms do not match');
    asn1.validateRSAAlgorithm(parsed.tbsCertificate.subjectPublicKeyInfo.algorithm);
    const native = new crypto.X509Certificate(der);
    assert(native.publicKey.asymmetricKeyType === 'rsa', 'Expected RSA public key');
    if (!native.raw.equals(der))
      throw new Error('Certificate encoding does not match native representation');
    const validity = {
      notBefore: certificateDate(native.validFrom),
      notAfter: certificateDate(native.validTo),
    };
    const seen = new Set<string>();
    for (const extension of parsed.tbsCertificate.extensions ?? []) {
      if (seen.has(extension.extnID)) throw new Error('Duplicate certificate extension');
      seen.add(extension.extnID);
      if (extension.extnID === asn1.keyUsageOID) {
        asn1.parseKeyUsage(extension.extnValue.buffer);
      } else if (extension.extnID === asn1.extendedKeyUsageOID) {
        asn1.parseASN(extension.extnValue.buffer, asn1X509.ExtendedKeyUsage);
      }
    }
    this.#data = { native, parsed, der, validity };
    certificates.set(this, this.#data);
  }

  [certificateDER](): Buffer {
    return Buffer.from(this.#data.der);
  }

  get publicKey(): crypto.KeyObject {
    return this.#data.native.publicKey;
  }

  get validity(): { notBefore: Date; notAfter: Date } {
    return copyValidity(this.#data.validity);
  }
}

export class CertificateSigningRequest {
  readonly #data: CSRData;

  constructor(pemOrDER: string | Uint8Array) {
    const der =
      typeof pemOrDER === 'string'
        ? asn1.decodePEM(pemOrDER, ['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST'])
        : Buffer.from(pemOrDER);
    const { parsed, publicKeyDER } = asn1.parseSignedASN(der, 'csr', asn1CSR.CertificationRequest);
    if (parsed.certificationRequestInfo.version !== 0) throw new Error('Unsupported CSR version');
    asn1.signatureParameters(parsed.signatureAlgorithm);
    const publicKey = asn1.publicKeyFromSPKI(
      parsed.certificationRequestInfo.subjectPKInfo,
      publicKeyDER
    );
    this.#data = { parsed, der, publicKey };
    requests.set(this, this.#data);
  }

  [csrDER](): Buffer {
    return Buffer.from(this.#data.der);
  }
}

/**
 * Returns the state this package copy parsed for a certificate. A certificate from another
 * package copy is read once, so callers must take every fact from the returned snapshot
 * and never from the object's public getters.
 *
 * @internal
 */
export function ownedCertificateData(certificate: CodeSigningCertificate): CertificateData {
  const data = certificates.get(certificate);
  if (!data) {
    const exportDER = certificate?.[certificateDER];
    assert(typeof exportDER === 'function', 'Expected package-owned certificate');
    // Treat transferred bytes as fresh input, applying every local parser check.
    return ownedCertificateData(new CodeSigningCertificate(exportDER.call(certificate)));
  }
  return data;
}

/** @internal */
export function getCertificateData(certificate: CodeSigningCertificate): CertificateData {
  const data = ownedCertificateData(certificate);
  const der = Buffer.from(data.der);
  return {
    der,
    native: new crypto.X509Certificate(der),
    parsed: asn1.parseASN(der, asn1X509.Certificate),
    validity: copyValidity(data.validity),
  };
}

function ownedCSRData(request: CertificateSigningRequest): CSRData {
  const data = requests.get(request);
  if (!data) {
    const exportDER = request?.[csrDER];
    assert(typeof exportDER === 'function', 'Expected package-owned CSR');
    return ownedCSRData(new CertificateSigningRequest(exportDER.call(request)));
  }
  return data;
}

/** @internal */
export function getCSRData(request: CertificateSigningRequest): CSRData {
  const data = ownedCSRData(request);
  const der = Buffer.from(data.der);
  return {
    der,
    parsed: asn1.parseASN(der, asn1CSR.CertificationRequest),
    publicKey: data.publicKey,
  };
}

export function parseCertificate(pem: string): CodeSigningCertificate {
  return new CodeSigningCertificate(pem);
}

export function parseCSR(pem: string): CertificateSigningRequest {
  return new CertificateSigningRequest(pem);
}

export function certificateToPEM(certificate: CodeSigningCertificate): string {
  return asn1.encodePEM('CERTIFICATE', ownedCertificateData(certificate).der);
}

export function csrToPEM(request: CertificateSigningRequest): string {
  return asn1.encodePEM('CERTIFICATE REQUEST', ownedCSRData(request).der);
}

function verifyCSR({ parsed, publicKey }: CSRData): boolean {
  const { hash, padding, saltLength } = asn1.signatureParameters(parsed.signatureAlgorithm);
  assert(parsed.certificationRequestInfoRaw, 'CSR signed content missing');
  const signed = Buffer.from(parsed.certificationRequestInfoRaw);
  const signature = Buffer.from(parsed.signature);
  if (padding !== crypto.constants.RSA_PKCS1_PSS_PADDING) {
    return crypto.verify(hash, signed, { key: publicKey, padding }, signature);
  }
  // Node has no independent MGF hash option. A validated RSA-PSS SPKI lets
  // OpenSSL apply the CSR's hash/MGF/salt constraints to the same RSA key.
  const constrained = new asn1X509.SubjectPublicKeyInfo({
    algorithm: parsed.signatureAlgorithm,
    subjectPublicKey: parsed.certificationRequestInfo.subjectPKInfo.subjectPublicKey,
  });
  try {
    const key = crypto.createPublicKey({
      key: asn1.encodeASN(constrained),
      format: 'der',
      type: 'spki',
    });
    return crypto.verify(hash, signed, { key, padding, saltLength }, signature);
  } catch {
    // OpenSSL throws for parameters it cannot apply, such as MGF1-MD5 or a salt longer
    // than the key allows. A signature the runtime cannot check is not a proof.
    return false;
  }
}

/** @internal */
export function getVerifiedCSR(request: CertificateSigningRequest) {
  // Import foreign requests once so verification and issuance share one snapshot.
  const data = getCSRData(request);
  assert(verifyCSR(data), 'CSR not self-signed');
  return { publicKey: data.publicKey, subject: data.parsed.certificationRequestInfo.subject };
}

/** @internal */
export function hasKeyUsage({ parsed }: CertificateData, flag: asn1X509.KeyUsageFlags): boolean {
  const extension = parsed.tbsCertificate.extensions?.find(
    (extension) => extension.extnID === asn1.keyUsageOID
  );
  return !!extension && (asn1.parseKeyUsage(extension.extnValue.buffer).toNumber() & flag) !== 0;
}

/** @internal */
export function hasExtendedKeyUsage({ parsed }: CertificateData, oid: string): boolean {
  const extension = parsed.tbsCertificate.extensions?.find(
    (extension) => extension.extnID === asn1.extendedKeyUsageOID
  );
  return (
    !!extension &&
    asn1.parseASN(extension.extnValue.buffer, asn1X509.ExtendedKeyUsage).includes(oid)
  );
}

/** @internal */
export function isCertificateSelfIssued({ parsed }: CertificateData): boolean {
  return asn1
    .encodeASN(parsed.tbsCertificate.issuer)
    .equals(asn1.encodeASN(parsed.tbsCertificate.subject));
}

/** @internal */
export function verifyCertificateSelfSignature({ native }: CertificateData): boolean {
  return native.verify(native.publicKey);
}
