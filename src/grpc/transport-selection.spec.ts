import { Test } from '@nestjs/testing';
import { IamAuthzModule } from '../iam-authz.module';
import { IAM_AUTHZ_CLIENT, IamAuthzClient } from '../client/iam-authz.client';
import { GrpcAuthorizationClient } from './grpc-authorization.client';

/**
 * `authorize` goes through the client its `transport` names, by both doors
 * into the module — and the gRPC one is opened at init and closed with the
 * application, by Nest, though a factory made it.
 */
describe('the authorize client, by transport', () => {
  const options = { baseUrl: 'http://iam.test/api/iam', apiKey: 'k' };
  const grpc = { kind: 'grpc' as const, url: '127.0.0.1:1', credentials: 'insecure' as const };

  const clientOf = async (module: ReturnType<typeof IamAuthzModule.forRoot>) => {
    const app = await Test.createTestingModule({ imports: [module] }).compile();
    await app.init();
    return { app, client: app.get<unknown>(IAM_AUTHZ_CLIENT) };
  };

  it('is HTTP by default', async () => {
    const { app, client } = await clientOf(IamAuthzModule.forRoot(options));
    expect(client).toBeInstanceOf(IamAuthzClient);
    await app.close();
  });

  it('is gRPC when configured, opened at init and closed with the app', async () => {
    const { app, client } = await clientOf(
      IamAuthzModule.forRoot({ ...options, transport: grpc }),
    );
    expect(client).toBeInstanceOf(GrpcAuthorizationClient);
    expect((client as { client?: unknown }).client).toBeDefined();

    await app.close();
    expect((client as { client?: unknown }).client).toBeUndefined();
  });

  it('is chosen once forRootAsync resolves its options', async () => {
    const { app, client } = await clientOf(
      IamAuthzModule.forRootAsync({ useFactory: () => ({ ...options, transport: grpc }) }),
    );
    expect(client).toBeInstanceOf(GrpcAuthorizationClient);
    await app.close();
  });
});
