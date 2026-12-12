import React, { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { onAuthStateChanged, signInWithPopup, signOut as firebaseSignOut, type User } from 'firebase/auth';
import { auth, googleAuthProvider } from '../lib/firebase';
import type { AuthenticatedActor } from '../domain/tenantContext';

interface AuthContextValue {
  firebaseUser: User | null;
  actor: AuthenticatedActor | null;
  idToken: string | null;
  loading: boolean;
  error: string | null;
  signIn: () => Promise<void>;
  signOut: () => Promise<void>;
  refreshSession: () => Promise<string | null>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [firebaseUser, setFirebaseUser] = useState<User | null>(null);
  const [actor, setActor] = useState<AuthenticatedActor | null>(null);
  const [idToken, setIdToken] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const syncBackendActor = useCallback(async (user: User | null) => {
    if (!user) {
      setIdToken(null);
      setActor(null);
      setLoading(false);
      return null;
    }

    try {
      const token = await user.getIdToken();
      setIdToken(token);
      const res = await fetch('/api/auth/me', {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body.error || 'Failed to verify authenticated session.');
      }
      const data = await res.json();
      setActor(data.actor);
      setError(null);
      return token;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Session synchronization error.');
      setActor(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (user) => {
      setFirebaseUser(user);
      void syncBackendActor(user);
    });
    return () => unsub();
  }, [syncBackendActor]);

  const signIn = useCallback(async () => {
    setError(null);
    setLoading(true);
    try {
      const cred = await signInWithPopup(auth, googleAuthProvider);
      await syncBackendActor(cred.user);
    } catch (err) {
      setLoading(false);
      setError(err instanceof Error ? err.message : 'Google sign-in failed or was cancelled.');
    }
  }, [syncBackendActor]);

  const signOut = useCallback(async () => {
    await firebaseSignOut(auth);
    setIdToken(null);
    setActor(null);
    setError(null);
  }, []);

  const refreshSession = useCallback(async () => {
    if (!firebaseUser) return null;
    const token = await firebaseUser.getIdToken(true);
    setIdToken(token);
    return token;
  }, [firebaseUser]);

  return (
    <AuthContext.Provider
      value={{
        firebaseUser,
        actor,
        idToken,
        loading,
        error,
        signIn,
        signOut,
        refreshSession,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider.');
  return ctx;
}
