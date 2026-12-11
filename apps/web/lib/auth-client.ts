import { createAuthClient } from 'better-auth/react';
import {
  jwtClient,
  organizationClient,
  twoFactorClient,
} from 'better-auth/client/plugins';
import { mantleAc, mantleRoles } from './access-control';

export const authClient = createAuthClient({
  plugins: [
    organizationClient({
      ac: mantleAc,
      roles: mantleRoles,
    }),
    jwtClient(),
    twoFactorClient({
      onTwoFactorRedirect() {
        if (typeof window !== 'undefined') {
          window.location.assign('/two-factor');
        }
      },
    }),
  ],
});

export async function fetchApiBearerToken(): Promise<string | null> {
  const result = await authClient.token();
  if (result.error || !result.data?.token) {
    return null;
  }
  return result.data.token;
}
