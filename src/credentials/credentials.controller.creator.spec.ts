import { HttpService } from '@nestjs/axios';
import { JwtService } from '@nestjs/jwt';
import { ClerkEmailsService } from 'src/clerk/clerk-emails.service';
import { KeypairChallengeService } from 'src/keypair-challenge/keypair-challenge.service';
import { CredentialType } from 'src/shared/typings/CredentialType';
import { CredentialVerificationStatus } from 'src/shared/typings/CredentialVerificationStatus';
import { ClerkRole, User } from 'src/users/user.entity';
import { UsersService } from 'src/users/users.service';
import { Credential } from './credential.entity';
import { CredentialsController } from './credentials.controller';
import { CredentialsService } from './credentials.service';

const creator = Object.assign(new User(), {
  id: 20,
  clerkRole: ClerkRole.Creator,
});

function verifiedCreatorCredential(
  credentialStatus: CredentialVerificationStatus,
): Credential {
  return Object.assign(new Credential(), {
    id: 4,
    issuerId: 10,
    userId: creator.id,
    credentialType: CredentialType.Creator,
    credentialStatus,
    credentialObject: {},
    token: '',
    value: 'did:web:issuer.example',
  });
}

describe('GET credentials/creator', () => {
  const credentialsService = { getCredentialsOfUserByType: jest.fn() };
  const controller = new CredentialsController(
    credentialsService as unknown as CredentialsService,
    {} as UsersService,
    {} as HttpService,
    {} as JwtService,
    {} as KeypairChallengeService,
    {} as ClerkEmailsService,
  );

  function storeVerifiedCreatorCredentials(credentials: Credential[]) {
    credentialsService.getCredentialsOfUserByType.mockImplementation(
      async (_user: User, type: CredentialType) =>
        type === CredentialType.Creator ? credentials : [],
    );
  }

  beforeEach(() => jest.resetAllMocks());

  it.each([
    CredentialVerificationStatus.Pending,
    CredentialVerificationStatus.Success,
    CredentialVerificationStatus.Revoked,
  ])('lists the Verified Creator credential while it is %s', async (status) => {
    storeVerifiedCreatorCredentials([verifiedCreatorCredential(status)]);

    const { verifiableCreator } = await controller.getCredentialsOfCreator(
      creator,
    );

    expect(verifiableCreator).toMatchObject({
      id: '4',
      type: CredentialType.Creator,
      status,
    });
  });

  it('has no Verified Creator credential before the creator requests one', async () => {
    storeVerifiedCreatorCredentials([]);

    const { verifiableCreator } = await controller.getCredentialsOfCreator(
      creator,
    );

    expect(verifiableCreator).toBeUndefined();
  });
});
