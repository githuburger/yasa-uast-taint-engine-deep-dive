import open from 'open';
import type { OAuthClientProvider } from '@modelcontextprotocol/sdk/client/auth.js';

export class RemoteOAuthProvider implements OAuthClientProvider {
  async redirectToAuthorization(authorizationUrl: URL): Promise<void> {
    const targetHref = authorizationUrl.toString();
    await open(targetHref);
  }
}
