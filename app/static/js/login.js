// No token handling here: both tokens are HttpOnly cookies that JavaScript cannot read.
const $ = (id) => document.getElementById(id);
let mode = "login";
let timer = null;

function showMeter(remaining, limit) {
  [...$("meter").children].forEach((bar, i) => bar.classList.toggle("used", i >= remaining));
  $("meterText").textContent = `${remaining} of ${limit} attempts left`;
}

function unlock() {
  clearInterval(timer);
  $("submit").disabled = false;
  $("meter").classList.remove("blocked");
}

// Ask the server where this client stands, so a reload or mode switch shows the truth
async function syncMeter() {
  const res = await fetch("/api/auth/limits");
  if (!res.ok) return;
  const state = (await res.json())[mode];
  unlock();
  showMeter(state.remaining, state.limit);
  if (state.remaining === 0) lock(state.retry_after);
}

function lock(seconds) {
  clearInterval(timer);
  $("submit").disabled = true;
  $("meter").classList.add("blocked");
  [...$("meter").children].forEach((bar) => bar.classList.remove("used"));
  const end = Date.now() + seconds * 1000;
  const tick = () => {
    const left = Math.ceil((end - Date.now()) / 1000);
    if (left > 0) {
      $("meterText").textContent = `Locked. Try again in ${left}s`;
      return;
    }
    $("message").textContent = "";
    syncMeter(); // may free only one slot, so show the real number
  };
  tick();
  timer = setInterval(tick, 250);
}

$("toggle").addEventListener("click", () => {
  mode = mode === "login" ? "register" : "login";
  $("submit").textContent = mode === "login" ? "Sign in" : "Create account";
  $("toggle").textContent = mode === "login" ? "No account? Create one" : "Have an account? Sign in";
  $("message").textContent = "";
  syncMeter();
});

$("form").addEventListener("submit", async (event) => {
  event.preventDefault();
  $("submit").disabled = true;
  $("message").textContent = "";
  try {
    const res = await fetch(`/api/auth/${mode}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: $("email").value, password: $("password").value }),
    });
    const data = await res.json();
    if (res.ok) {
      // Confirm the browser actually kept the Secure cookies before redirecting
      if ((await fetch("/api/auth/me")).ok) return location.assign("/site");
      $("message").textContent = "Your browser dropped the secure cookies. Use Chrome or Firefox, or run with HTTPS=1.";
    } else {
      $("message").textContent = data.error;
    }
    const remaining = res.headers.get("X-RateLimit-Remaining");
    if (res.status === 429) return lock(data.retry_after);
    if (remaining !== null) showMeter(Number(remaining), Number(res.headers.get("X-RateLimit-Limit")));
  } catch {
    $("message").textContent = "Could not reach the server.";
  }
  $("submit").disabled = false;
});

// Already signed in, or holding a valid refresh token? Go straight to the site.
(async () => {
  if (await refreshSession()) return location.replace("/site");
  syncMeter();
})();
