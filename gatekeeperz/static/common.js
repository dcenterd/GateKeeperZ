/* Shared by every page: section links in the sidebar, and "Log in" / user + "Log out". */
document.querySelector(".topbar nav a.active")?.scrollIntoView({ block: "nearest", inline: "center" });      // on a phone the menu may be wider than the screen
const calm = matchMedia("(prefers-reduced-motion: reduce)");
/* Scrolls the page to an element. The aim is taken again on every frame, because cards above it may still grow while their data loads.
   The visitor's own wheel, touch, click or key stops it. */
let glide = 0, chosen = null;
function glideTo(el) {
  const page = document.documentElement, aim = () => {
    const y = el.getBoundingClientRect().top + scrollY - (parseFloat(getComputedStyle(page).scrollPaddingTop) || 0);
    return Math.max(0, Math.min(y, page.scrollHeight - innerHeight));
  };
  chosen = el;
  const me = ++glide, from = scrollY, time = calm.matches ? 0 : Math.min(1000, 420 + Math.abs(aim() - from) / 8);
  if (!el.hasAttribute("tabindex")) el.tabIndex = -1;                // the keyboard goes on from the section, as with a normal link
  el.focus({ preventScroll: true });
  let start;
  const step = now => {
    if (me !== glide) return;
    start ??= now;
    const t = time ? Math.min(1, (now - start) / time) : 1, eased = t < .5 ? 4 * t ** 3 : 1 - (2 - 2 * t) ** 3 / 2;
    scrollTo({ top: from + (aim() - from) * eased, behavior: "instant" });
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}
for (const e of ["wheel", "touchstart", "pointerdown", "keydown"]) addEventListener(e, () => { glide++; }, { passive: true, capture: true });   // capture: before a key or click starts a new one
document.addEventListener("click", e => {
  const a = e.target.closest?.('a[href^="#"]'), el = a && document.getElementById(decodeURIComponent(a.hash.slice(1)));
  if (!el || e.defaultPrevented || e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
  e.preventDefault();
  if (location.hash !== a.hash) history.pushState(null, "", a.hash);
  glideTo(el);
});
(() => {
  const active = document.querySelector(".topbar nav a.active"), cards = [...new Set([...document.querySelectorAll("main .card h2, main section[data-toc]")].map(e => e.closest(".card, section[data-toc]")))];
  // the list of the page that was open before folds up while the new one unfolds
  let before = null;
  try { before = JSON.parse(sessionStorage.getItem("toc")); sessionStorage.removeItem("toc"); } catch (e) { /* no storage: only the new list moves */ }
  const same = before?.href === active?.getAttribute("href"), old = before && !same && [...document.querySelectorAll(".topbar nav > a")].find(a => a.getAttribute("href") === before.href);
  if (old && !before.folded && !calm.matches) {
    const box = document.createElement("div"), list = document.createElement("div");
    box.className = "toc open"; box.inert = true; list.className = "toc-list";
    for (const n of before.names) { const a = document.createElement("a"); a.textContent = n; list.append(a); }
    box.append(list); old.after(box);
    requestAnimationFrame(() => requestAnimationFrame(() => box.classList.remove("open")));
    setTimeout(() => box.remove(), 600);
  }
  if (!active || cards.length < 3) return;
  const toc = document.createElement("div"), list = document.createElement("div");
  toc.className = "toc"; list.className = "toc-list"; toc.append(list);
  const links = cards.map((card, i) => {
    const a = document.createElement("a"), name = card.querySelector("h2")?.cloneNode(true);
    name?.querySelectorAll(".sub").forEach(s => s.remove());
    if (!card.id) card.id = "sec-" + (i + 1);
    a.href = "#" + card.id;
    a.textContent = (card.dataset.toc || name.textContent).trim();
    list.append(a);
    return [card, a];
  });
  active.after(toc);
  // a click on the open page's menu item folds its list, the next click unfolds it
  let open = !(same && before.folded);
  const show = () => { toc.classList.toggle("open", open); toc.inert = !open; active.setAttribute("aria-expanded", open); };
  active.classList.add("folds");
  if (same) show();                                                    // the same page again: as it was left
  else requestAnimationFrame(() => requestAnimationFrame(show));
  active.addEventListener("click", e => {
    if (e.button || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey || getComputedStyle(toc).display === "none") return;     // no list on small screens
    e.preventDefault();
    open = !open; show();
  });
  addEventListener("pagehide", () => {
    try { sessionStorage.setItem("toc", JSON.stringify({ href: active.getAttribute("href"), folded: !open, names: links.filter(([c]) => !c.hidden).map(([, a]) => a.textContent) })); } catch (e) { /* no storage */ }
  });
  const mark = () => {
    let cur = null, at = null;
    for (const [card, a] of links) {
      a.hidden = card.hidden;                                  // e.g. the interfaces card before there is anything to show
      a.classList.remove("here");
      if (!card.hidden && card.getBoundingClientRect().top < 160) { cur = a; at = card; }
    }
    if (innerHeight + scrollY >= document.documentElement.scrollHeight - 4) cur = links.filter(([c]) => !c.hidden).pop()[1];
    // two cards side by side start at the same height: the one that was clicked counts
    const own = chosen && at && chosen !== at && Math.abs(chosen.getBoundingClientRect().top - at.getBoundingClientRect().top) < 2 && links.find(([c]) => c === chosen);
    if (own && cur) cur = own[1];
    if (cur) cur.classList.add("here");
  };
  let queued = false;
  addEventListener("scroll", () => { if (!queued) { queued = true; requestAnimationFrame(() => { queued = false; mark(); }); } }, { passive: true });
  setInterval(mark, 3000);
  mark();
})();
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
