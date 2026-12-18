// Every page: the ⓘ buttons of table headers (#79). Each toggles the help
// text it controls (aria-controls); Escape or a click elsewhere closes it.
// Without JavaScript the same text is the header's tooltip.
(function () {
  "use strict";
  function target(btn) {
    return document.getElementById(btn.getAttribute("aria-controls"));
  }
  function close(btn) {
    var t = target(btn);
    if (t) t.hidden = true;
    btn.setAttribute("aria-expanded", "false");
  }
  function closeAll(except) {
    document.querySelectorAll('button.colhelp[aria-expanded="true"]').forEach(function (b) {
      if (b !== except) close(b);
    });
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest("button.colhelp") : null;
    if (!btn) {
      if (!(ev.target.closest && ev.target.closest(".colhelp-text"))) closeAll(null);
      return;
    }
    ev.preventDefault();
    var t = target(btn);
    if (!t) return;
    closeAll(btn);
    var open = btn.getAttribute("aria-expanded") === "true";
    t.hidden = open;
    btn.setAttribute("aria-expanded", open ? "false" : "true");
  });
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") closeAll(null);
  });
})();

// Times: <time class="local" datetime="RFC3339"> shows the viewer's local
// time; <time class="countdown"> counts down. Without JavaScript they show
// the server's UTC rendering.
(function () {
  "use strict";
  function pad(n) { return n < 10 ? "0" + n : "" + n; }
  function local(el) {
    var d = new Date(el.getAttribute("datetime"));
    if (isNaN(d)) return;
    var today = new Date();
    var s = pad(d.getHours()) + ":" + pad(d.getMinutes());
    if (d.toDateString() !== today.toDateString()) s = d.toLocaleDateString() + " " + s;
    el.textContent = s + " (your time)";
    el.title = d.toString();
  }
  function left(el) {
    var ms = new Date(el.getAttribute("datetime")) - new Date();
    if (isNaN(ms)) return;
    if (ms <= 0) { el.textContent = "ended"; return; }
    var m = Math.floor(ms / 60000), h = Math.floor(m / 60);
    el.textContent = (h > 0 ? h + "h " + (m % 60) + "m" : m + "m " + pad(Math.floor(ms / 1000) % 60) + "s") + " left";
  }
  function all() {
    document.querySelectorAll("time.local").forEach(local);
    document.querySelectorAll("time.countdown").forEach(left);
  }
  document.addEventListener("DOMContentLoaded", all);
  document.addEventListener("htmx:afterSwap", all);
  setInterval(function () { document.querySelectorAll("time.countdown").forEach(left); }, 1000);

  // "Not past" fields: UTC without JavaScript; here the viewer's local time,
  // sent with its zone in until_utc.
  function stamp(d) {
    return d.getFullYear() + "-" + pad(d.getMonth() + 1) + "-" + pad(d.getDate()) + "T" + pad(d.getHours()) + ":" + pad(d.getMinutes());
  }
  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll('input[type="datetime-local"][name="until"]').forEach(function (el) {
      var zone = el.parentNode.querySelector(".until-zone");
      if (zone) zone.textContent = "(your time)";
      var d = new Date(el.getAttribute("data-utc") || "");
      if (!isNaN(d)) el.value = stamp(d);
      var utc = document.createElement("input");
      utc.type = "hidden";
      utc.name = "until_utc";
      el.form.appendChild(utc);
      el.form.addEventListener("submit", function () {
        var v = new Date(el.value);
        utc.value = isNaN(v) ? "" : v.toISOString();
      });
    });
  });

  // Copy buttons: <button class="copy" data-copy="text">.
  document.addEventListener("click", function (ev) {
    var b = ev.target.closest ? ev.target.closest("button.copy") : null;
    if (!b || !navigator.clipboard) return;
    ev.preventDefault();
    navigator.clipboard.writeText(b.getAttribute("data-copy")).then(function () {
      var t = b.textContent; b.textContent = "Copied"; setTimeout(function () { b.textContent = t; }, 1500);
    });
  });
})();
