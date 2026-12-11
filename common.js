/* Shared by every page: shows "Log in" / user + "Log out" in the top bar. */
(async () => {
  const el = document.getElementById("authlink");
  if (!el) return;
  try {
    const a = await (await fetch("/api/auth")).json();
    if (a.logged_in) {
      el.innerHTML = `<span class="sub">${a.user}</span><button id="logoutBtn">Log out</button>`;
      document.getElementById("logoutBtn").onclick = async () => {
        await fetch("/api/logout", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
        location.href = "/";
      };
    } else {
      el.innerHTML = `<a href="/login?next=${encodeURIComponent(location.pathname)}">Log in</a>`;
    }
    window.AUTH = a;
  } catch (e) { /* offline: leave blank */ }
})();
