const status = document.getElementById("status");

// If the access token has expired, rotate with the refresh token and retry once
async function authFetch(url) {
  let res = await fetch(url);
  if (res.status !== 401) return { res, refreshed: false };
  if (!(await refreshSession())) return location.assign("/");
  res = await fetch(url);
  return { res, refreshed: true };
}

document.getElementById("check").addEventListener("click", async () => {
  const result = await authFetch("/api/auth/me");
  if (!result) return;
  const data = await result.res.json();
  status.textContent = result.res.ok
    ? `Session valid for ${data.user.email}${result.refreshed ? " (access token was just refreshed)" : ""}`
    : data.error;
});

document.getElementById("logout").addEventListener("click", async () => {
  await fetch("/api/auth/logout", { method: "POST" });
  location.assign("/");
});
