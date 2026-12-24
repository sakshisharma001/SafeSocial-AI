import { useEffect, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { AuthView } from './components/AuthView';
import { DashboardView } from './components/DashboardView';
import { api, getStoredToken, setStoredToken } from './lib/api';
import type { AuthResponse, UserProfile } from './types/api';

export function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [initializing, setInitializing] = useState(true);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setInitializing(false);
      return;
    }

    api
      .me()
      .then((profile) => setUser(profile))
      .catch(() => {
        setStoredToken(null);
        setUser(null);
      })
      .finally(() => setInitializing(false));
  }, []);

  function handleAuthenticated(auth: AuthResponse) {
    setStoredToken(auth.accessToken);
    setUser({
      userId: auth.userId,
      email: auth.email,
      role: auth.role,
      createdAt: new Date().toISOString(),
    });
  }

  function handleLogout() {
    setStoredToken(null);
    setUser(null);
  }

  if (initializing) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-50 text-slate-600 gap-2 text-sm">
        <Loader2 className="w-4 h-4 animate-spin" />
        Loading SafeSocial AI...
      </div>
    );
  }

  return user ? (
    <DashboardView user={user} onLogout={handleLogout} />
  ) : (
    <AuthView onAuthenticated={handleAuthenticated} />
  );
}

export default App;
