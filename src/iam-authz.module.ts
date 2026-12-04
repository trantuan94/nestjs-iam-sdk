import { DynamicModule, Global, Module, Provider, type ModuleMetadata } from '@nestjs/common';
import { APP_GUARD, DiscoveryModule } from '@nestjs/core';
import { BindAuthzPipe } from './checker/decorators';
import { IamAuthz } from './checker/iam-authz.service';
import { IAM_AUTHZ_CLIENT, IamAuthzClient } from './client/iam-authz.client';
import { IamAuthzGuard } from './guard/iam-authz.guard';
import { RouteAudit } from './guard/route-audit';
import { GrpcAuthorizationClient } from './grpc/grpc-authorization.client';
import {
  IAM_AUTHZ_OPTIONS,
  resolveOptions,
  type IamAuthzOptions,
  type ResolvedIamAuthzOptions,
} from './options';
import { IamServiceClient } from './service/iam-service.client';

export interface IamAuthzAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  inject?: unknown[];
  useFactory: (...args: never[]) => IamAuthzOptions | Promise<IamAuthzOptions>;
  /**
   * `global` decides whether a provider is REGISTERED, which happens before the
   * factory runs — so for the async form it is stated here, not in the factory.
   */
  global?: boolean;
}

/**
 * The client `authorize` goes through, by `transport`: HTTP by default, gRPC
 * when configured (`GrpcAuthorizationClient`). A factory, so `forRootAsync`
 * chooses once its options resolve; Nest still runs the chosen instance's
 * `onModuleInit` (which opens the gRPC channel) and `onModuleDestroy`.
 */
const authorizationClientProvider: Provider = {
  provide: IAM_AUTHZ_CLIENT,
  inject: [IAM_AUTHZ_OPTIONS],
  useFactory: (options: ResolvedIamAuthzOptions) =>
    options.transport.kind === 'grpc'
      ? new GrpcAuthorizationClient(options)
      : new IamAuthzClient(options),
};

/** Everything but the options and the clients, shared with `IamAuthzTestingModule`. */
export const coreProviders = (global: boolean): Provider[] => [
  IamAuthz,
  IamAuthzGuard,
  BindAuthzPipe,
  RouteAudit,
  ...(global ? [{ provide: APP_GUARD, useExisting: IamAuthzGuard }] : []),
];

export const CORE_EXPORTS = [
  IamAuthz,
  IamAuthzGuard,
  BindAuthzPipe,
  IAM_AUTHZ_OPTIONS,
  IAM_AUTHZ_CLIENT,
  IamServiceClient,
];

/**
 * ```ts
 * IamAuthzModule.forRoot({ baseUrl: 'https://iam.example.com/api/iam', apiKey: process.env.IAM_API_KEY })
 * ```
 *
 * Global: import it once, in the root module. The options are validated when
 * the module is built, so a missing key fails the boot, not the first request.
 */
@Global()
@Module({})
export class IamAuthzModule {
  static forRoot(options: IamAuthzOptions): DynamicModule {
    const resolved = resolveOptions(options);
    return {
      module: IamAuthzModule,
      imports: [DiscoveryModule],
      providers: [
        { provide: IAM_AUTHZ_OPTIONS, useValue: resolved },
        authorizationClientProvider,
        IamServiceClient,
        ...coreProviders(!!resolved.global),
      ],
      exports: CORE_EXPORTS,
    };
  }

  static forRootAsync(options: IamAuthzAsyncOptions): DynamicModule {
    const global = !!options.global;
    return {
      module: IamAuthzModule,
      imports: [DiscoveryModule, ...(options.imports ?? [])],
      providers: [
        {
          provide: IAM_AUTHZ_OPTIONS,
          inject: (options.inject ?? []) as never[],
          useFactory: async (...args: never[]) => {
            const value = await options.useFactory(...args);
            if (value && value.global !== undefined && !!value.global !== global) {
              throw new Error(
                'IamAuthzModule.forRootAsync: set `global` on the async options, not in the factory',
              );
            }
            return resolveOptions({ ...value, global });
          },
        },
        authorizationClientProvider,
        IamServiceClient,
        ...coreProviders(global),
      ],
      exports: CORE_EXPORTS,
    };
  }
}
