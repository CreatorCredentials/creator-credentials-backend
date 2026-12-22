import { Crypto } from '@peculiar/webcrypto';
import {
  JsonGeneralNames,
  SubjectAlternativeNameExtension,
  X509CertificateGenerator,
  cryptoProvider,
} from '@peculiar/x509';
import { ClerkRole, User } from 'src/users/user.entity';
import {
  buildCreatorCredentialObject,
  resolveIssuerDidFromCert,
} from './credentials.helpers';
import {
  EphemeralPlatformSigner,
  PLATFORM_DID,
  installEphemeralPlatformSigner,
} from '../../test/support/platform-signer';

const CREATOR_SCHEMA_ID =
  'https://raw.githubusercontent.com/CreatorCredentials/specifications/main/json-schema/verification-credentials/creator/schema.json';
const SUBJECT_DID_KEY = 'did:key:zAliceExternal';

const pemOf = (certificateBase64: string) =>
  `-----BEGIN CERTIFICATE-----\n${certificateBase64}\n-----END CERTIFICATE-----\n`;

const EC_P256 = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };

/** A self-signed issuer certificate with the given subject and subject alternative names. */
async function issuerCertificatePem(
  subject: string,
  subjectAlternativeNames: JsonGeneralNames = [],
): Promise<string> {
  const webcrypto = new Crypto();
  cryptoProvider.set(webcrypto);
  const keys = await webcrypto.subtle.generateKey(EC_P256, true, [
    'sign',
    'verify',
  ]);
  const certificate = await X509CertificateGenerator.createSelfSigned({
    serialNumber: '01',
    name: subject,
    notBefore: new Date('2026-01-01T00:00:00Z'),
    notAfter: new Date('2036-01-01T00:00:00Z'),
    signingAlgorithm: EC_P256,
    keys,
    extensions: subjectAlternativeNames.length
      ? [new SubjectAlternativeNameExtension(subjectAlternativeNames)]
      : [],
  });
  return certificate.toString('pem');
}

describe('resolveIssuerDidFromCert', () => {
  it('takes the DID the certificate states as a URI, not the organisation name in the CN', async () => {
    const certificate = await issuerCertificatePem('CN=ISSUER B.V., C=NL', [
      { type: 'url', value: 'did:web:issuer.example' },
    ]);

    expect(resolveIssuerDidFromCert(certificate)).toBe(
      'did:web:issuer.example',
    );
  });

  it('prefers the stated DID over a DNS name', async () => {
    const certificate = await issuerCertificatePem('CN=ISSUER B.V., C=NL', [
      { type: 'dns', value: 'www.issuer.example' },
      { type: 'url', value: 'did:web:issuer.example' },
    ]);

    expect(resolveIssuerDidFromCert(certificate)).toBe(
      'did:web:issuer.example',
    );
  });

  it('ignores a URI that is not a DID', async () => {
    const certificate = await issuerCertificatePem('CN=ISSUER B.V., C=NL', [
      { type: 'url', value: 'https://issuer.example/about' },
      { type: 'dns', value: 'issuer.example' },
    ]);

    expect(resolveIssuerDidFromCert(certificate)).toBe(
      'did:web:issuer.example',
    );
  });

  it('derives the DID from the DNS name when no DID is stated', async () => {
    const certificate = await issuerCertificatePem('CN=ISSUER B.V., C=NL', [
      { type: 'dns', value: 'issuer.example' },
    ]);

    expect(resolveIssuerDidFromCert(certificate)).toBe(
      'did:web:issuer.example',
    );
  });

  it('falls back to the CN when the certificate has no subject alternative name', async () => {
    const certificate = await issuerCertificatePem(
      'CN=did:web:issuer.example, C=NL',
    );

    expect(resolveIssuerDidFromCert(certificate)).toBe(
      'did:web:issuer.example',
    );
  });
});

describe('buildCreatorCredentialObject', () => {
  let signer: EphemeralPlatformSigner;
  let issuer: User;

  beforeAll(async () => {
    signer = await installEphemeralPlatformSigner();
    issuer = Object.assign(new User(), {
      id: 10,
      clerkRole: ClerkRole.Issuer,
      domain: 'issuer.example',
      externalCertPem: pemOf(signer.certificateBase64),
    });
  });

  afterAll(() => signer.cleanup());

  it('describes a VerifiableCreator issued by the certificate holder for the proven did:key', () => {
    const credentialObject = buildCreatorCredentialObject(
      SUBJECT_DID_KEY,
      issuer,
    );

    expect(credentialObject).toMatchObject({
      type: [
        'VerifiableCredential',
        'VerifiableAttestation',
        'VerifiableCreator',
      ],
      issuer: PLATFORM_DID,
      credentialSubject: { id: SUBJECT_DID_KEY, verifiedBy: 'issuer.example' },
      credentialSchema: [{ id: CREATOR_SCHEMA_ID, type: 'JsonSchema' }],
      termsOfUse: {
        type: 'PresentationPolicy',
        confidentialityLevel: 'public',
        pii: 'none',
      },
    });
    expect(credentialObject.id).toMatch(/^urn:uuid:/);
  });

  it('names the certificate host as verifier when the issuer has no domain', () => {
    const certOnlyIssuer = Object.assign(new User(), {
      ...issuer,
      domain: null,
    });

    const credentialObject = buildCreatorCredentialObject(
      SUBJECT_DID_KEY,
      certOnlyIssuer,
    );

    expect(credentialObject.credentialSubject.verifiedBy).toBe(
      PLATFORM_DID.replace('did:web:', ''),
    );
  });
});
