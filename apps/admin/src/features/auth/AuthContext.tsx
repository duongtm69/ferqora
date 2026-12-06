import React, { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { AdminMeResponse, FerqoraClient } from '@ferqora/sdk';
import {
  createAdminSdkClient,
  getStoredSessionToken,
  setStoredSessionToken,
} from '../../lib/sdk';
import { isStepUpFresh } from '../../lib/permissions';

interface StepUpRequest {
  readonly actionLabel: string;
  readonly resolve: (ok: boolean) => void;
}

interface AuthContextValue {
  readonly user: AdminMeResponse | null;
  readonly token: string | null;
  readonly loading: boolean;
  readonly sessionExpiredReason: string | null;
  readonly client: FerqoraClient;
  readonly isStepUpActive: boolean;
  readonly establishSession: (accessToken: string) => Promise<AdminMeResponse>;
  readonly refreshSession: () => Promise<AdminMeResponse | null>;
  readonly rotateSessionWithMfa: (code: { totpCode?: string; recoveryCode?: string }) => Promise<void>;
  readonly verifyStepUp: (code: { totpCode?: string; recoveryCode?: string }) => Promise<void>;
  readonly ensureStepUp: (actionLabel: string) => Promise<boolean>;
  readonly logout: () => Promise<void>;
  readonly clearExpiredReason: () => void;
  readonly pendingStepUp: StepUpRequest | null;
  readonly cancelStepUp: () => void;
  readonly completeStepUpSuccess: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [token, setToken] = useState<string | null>(() => getStoredSessionToken());
  const [user, setUser] = useState<AdminMeResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(Boolean(getStoredSessionToken()));
  const [sessionExpiredReason, setSessionExpiredReason] = useState<string | null>(null);
  const [pendingStepUp, setPendingStepUp] = useState<StepUpRequest | null>(null);

  const handleUnauthorized = useCallback(() => {
    setStoredSessionToken(null);
    setToken(null);
    setUser(null);
    setSessionExpiredReason('Your admin session expired or was revoked. Please sign in again.');
  }, []);

  const client = useMemo(
    () => createAdminSdkClient(token, handleUnauthorized),
    [token, handleUnauthorized]
  );

  const clientRef = useRef(client);
  clientRef.current = client;

  const refreshSession = useCallback(async (): Promise<AdminMeResponse | null> => {
    const activeToken = getStoredSessionToken();
    if (!activeToken) {
      setUser(null);
      setLoading(false);
      return null;
    }
    try {
      const scopedClient = createAdminSdkClient(activeToken);
      const me = await scopedClient.adminGetMe();
      setToken(activeToken);
      setUser(me);
      setSessionExpiredReason(null);
      return me;
    } catch {
      setStoredSessionToken(null);
      setToken(null);
      setUser(null);
      setSessionExpiredReason('Your session is no longer valid. Please authenticate again.');
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (getStoredSessionToken()) {
      void refreshSession();
    } else {
      setLoading(false);
    }
  }, [refreshSession]);

  const establishSession = useCallback(async (accessToken: string): Promise<AdminMeResponse> => {
    setStoredSessionToken(accessToken);
    setToken(accessToken);
    const scopedClient = createAdminSdkClient(accessToken);
    const me = await scopedClient.adminGetMe();
    setUser(me);
    setSessionExpiredReason(null);
    setLoading(false);
    return me;
  }, []);

  const verifyStepUp = useCallback(
    async (code: { totpCode?: string; recoveryCode?: string }) => {
      const currentToken = getStoredSessionToken();
      if (!currentToken) {
        throw new Error('No active session to verify Step-Up MFA');
      }
      const res = await clientRef.current.adminVerifyMfa(
        {
          ...(code.totpCode ? { totp_code: code.totpCode } : {}),
          ...(code.recoveryCode ? { recovery_code: code.recoveryCode } : {}),
        },
        currentToken
      );
      if (res.access_token) {
        setStoredSessionToken(res.access_token);
        setToken(res.access_token);
      }
      await refreshSession();
    },
    [refreshSession]
  );

  const rotateSessionWithMfa = useCallback(
    async (code: { totpCode?: string; recoveryCode?: string }) => {
      const currentToken = getStoredSessionToken();
      if (!currentToken) {
        throw new Error('No active session');
      }
      const res = await clientRef.current.adminVerifyMfa(
        {
          ...(code.totpCode ? { totp_code: code.totpCode } : {}),
          ...(code.recoveryCode ? { recovery_code: code.recoveryCode } : {}),
          rotate_session: true,
        },
        currentToken
      );
      if (res.access_token) {
        await establishSession(res.access_token);
      } else {
        await refreshSession();
      }
    },
    [establishSession, refreshSession]
  );

  const ensureStepUp = useCallback(
    async (actionLabel: string): Promise<boolean> => {
      if (isStepUpFresh(user?.step_up_verified_until)) {
        return true;
      }
      return new Promise<boolean>((resolve) => {
        setPendingStepUp({ actionLabel, resolve });
      });
    },
    [user?.step_up_verified_until]
  );

  const cancelStepUp = useCallback(() => {
    setPendingStepUp((prev) => {
      prev?.resolve(false);
      return null;
    });
  }, []);

  const completeStepUpSuccess = useCallback(() => {
    setPendingStepUp((prev) => {
      prev?.resolve(true);
      return null;
    });
  }, []);

  const logout = useCallback(async () => {
    try {
      if (getStoredSessionToken()) {
        await clientRef.current.adminLogout();
      }
    } catch {
      // Clear local session even if server already revoked it
    } finally {
      setStoredSessionToken(null);
      setToken(null);
      setUser(null);
      setSessionExpiredReason(null);
    }
  }, []);

  const clearExpiredReason = useCallback(() => setSessionExpiredReason(null), []);

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      loading,
      sessionExpiredReason,
      client,
      isStepUpActive: isStepUpFresh(user?.step_up_verified_until),
      establishSession,
      refreshSession,
      rotateSessionWithMfa,
      verifyStepUp,
      ensureStepUp,
      logout,
      clearExpiredReason,
      pendingStepUp,
      cancelStepUp,
      completeStepUpSuccess,
    }),
    [
      user,
      token,
      loading,
      sessionExpiredReason,
      client,
      establishSession,
      refreshSession,
      rotateSessionWithMfa,
      verifyStepUp,
      ensureStepUp,
      logout,
      clearExpiredReason,
      pendingStepUp,
      cancelStepUp,
      completeStepUpSuccess,
    ]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
