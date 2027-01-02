import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from 'react';
import {
  apiClient,
  setApiCsrfToken,
  setApiSessionExpiredHandler,
} from '../services/api/client';
import type { AuthStatusResponse } from '../types/domain';
import { type Permission, type UserRole } from '../utils/authPolicy';

export interface AuthContextValue {
  authStatus: AuthStatusResponse | null;
  loading: boolean;
  sessionExpired: boolean;
  clearSessionExpired: () => void;
  refreshAuth: () => Promise<void>;
  signInDevLocal: (payload: {
    email: string;
    displayName: string;
    role: UserRole;
  }) => Promise<AuthStatusResponse>;
  switchWorkspace: (workspaceId: string) => Promise<AuthStatusResponse>;
  rotateSession: () => Promise<AuthStatusResponse>;
  logout: () => Promise<void>;
  can: (permission: Permission) => boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [sessionExpired, setSessionExpired] = useState(false);

  const applyStatus = useCallback((status: AuthStatusResponse | null) => {
    setAuthStatus(status);
    setApiCsrfToken(status?.csrfToken ?? null);
  }, []);

  const refreshAuth = useCallback(async () => {
    try {
      const status = await apiClient.getAuthStatus();
      applyStatus(status);
    } catch {
      applyStatus(null);
    } finally {
      setLoading(false);
    }
  }, [applyStatus]);

  useEffect(() => {
    setApiSessionExpiredHandler(() => {
      setSessionExpired(true);
      setApiCsrfToken(null);
      setAuthStatus((prev) =>
        prev
          ? {
              ...prev,
              authenticated: false,
              user: null,
              permissions: [],
              csrfToken: null,
              activeWorkspaceId: null,
              mode: prev.oidcConfigured && !prev.configured
                ? 'oidc_pending_verification'
                : 'local_demo_only_until_auth_configured',
            }
          : null,
      );
    });
    void refreshAuth();
    return () => {
      setApiSessionExpiredHandler(null);
    };
  }, [refreshAuth]);

  const signInDevLocal = useCallback(
    async (payload: { email: string; displayName: string; role: UserRole }) => {
      const next = await apiClient.createDevSession(payload);
      setSessionExpired(false);
      applyStatus(next);
      return next;
    },
    [applyStatus],
  );

  const switchWorkspace = useCallback(
    async (workspaceId: string) => {
      const next = await apiClient.switchWorkspace(workspaceId);
      setSessionExpired(false);
      applyStatus(next);
      return next;
    },
    [applyStatus],
  );

  const rotateSession = useCallback(async () => {
    const next = await apiClient.rotateSession();
    setSessionExpired(false);
    applyStatus(next);
    return next;
  }, [applyStatus]);

  const logout = useCallback(async () => {
    try {
      await apiClient.logout();
    } finally {
      setApiCsrfToken(null);
      setSessionExpired(false);
      await refreshAuth();
    }
  }, [refreshAuth]);

  const can = useCallback(
    (permission: Permission) => {
      if (!authStatus) return false;
      // When authenticated, enforce the exact backend-issued permission list.
      if (authStatus.authenticated) {
        return authStatus.permissions.includes(permission);
      }
      // In unauthenticated local preview mode (not enforced), avoid claiming admin privileges.
      if (!authStatus.enforced) {
        if (permission === 'users:admin' || permission === 'workspaces:admin') {
          return false;
        }
        return true;
      }
      return false;
    },
    [authStatus],
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      authStatus,
      loading,
      sessionExpired,
      clearSessionExpired: () => setSessionExpired(false),
      refreshAuth,
      signInDevLocal,
      switchWorkspace,
      rotateSession,
      logout,
      can,
    }),
    [
      authStatus,
      loading,
      sessionExpired,
      refreshAuth,
      signInDevLocal,
      switchWorkspace,
      rotateSession,
      logout,
      can,
    ],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used within an AuthProvider.');
  }
  return ctx;
}
