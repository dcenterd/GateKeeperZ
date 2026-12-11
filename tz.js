/* Timezone for everything the pages display. Loaded synchronously in <head> (before the page scripts);
   the server prepends  window.SERVER_TZ = "<IANA name>";  window.CONFIG_TZ = "server" | "browser" | "<IANA name>";
   CONFIG_TZ is the choice an administrator saved on the Settings page (Display time zone). */
(() => {
  const valid = z => { try { new Intl.DateTimeFormat([], { timeZone: z }); return true; } catch (e) { return false; } };
  const BROWSER_TZ = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const SERVER = valid(window.SERVER_TZ) ? window.SERVER_TZ : BROWSER_TZ;
  const choice = window.CONFIG_TZ || "server";
  window.SERVER_TZ_NAME = SERVER; window.BROWSER_TZ_NAME = BROWSER_TZ;
  window.TZ = choice === "server" ? SERVER : choice === "browser" ? BROWSER_TZ : (valid(choice) ? choice : SERVER);

  const parts = d => Object.fromEntries(new Intl.DateTimeFormat("en-GB", {
    timeZone: TZ, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", weekday: "short",
  }).formatToParts(d).map(x => [x.type, x.value]));
  const DOW = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
  window.tzParts = parts;
  window.hourOf = ts => +parts(new Date(ts * 1000)).hour;                       // replaces getHours()
  window.dowNow = () => DOW.indexOf(parts(new Date()).weekday);                  // replaces getDay() (0 = Sunday)
  window.hourNow = () => +parts(new Date()).hour;
  window.todayIso = () => { const p = parts(new Date()); return `${p.year}-${p.month}-${p.day}`; };
  window.hms = ts => { const p = parts(new Date(ts * 1000)); return `${p.hour}:${p.minute}:${p.second}`; };

})();
