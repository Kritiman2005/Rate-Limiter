// Refresh tokens work only once, so tabs must take turns refreshing.
// Whoever waited finds the session already renewed and does not refresh again.
function refreshSession() {
  const run = async () => {
    if ((await fetch("/api/auth/me")).ok) return true;
    return (await fetch("/api/auth/refresh", { method: "POST" })).ok;
  };
  // Web Locks are shared by every tab on this origin (secure contexts only)
  return navigator.locks ? navigator.locks.request("auth-refresh", run) : run();
}
