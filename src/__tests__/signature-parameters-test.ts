import { AlgorithmIdentifier } from '@peculiar/asn1-x509';
import { Constructed, Integer, Null, ObjectIdentifier, Sequence } from 'asn1js';
import { constants } from 'node:crypto';

import { signatureParameters } from '../asn1';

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
