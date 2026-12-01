// The page's only script.
// 1. While a page waits for a phone (or for an answer to be carried out) it looks again every few seconds, and at
//    once when it comes back to the screen. Without the script the page refreshes itself (<noscript>) and has a
//    button for it.
// 2. Through a reverse proxy: it opens one WebSocket through the same proxy. When that comes through, the page is
//    loaded again and shows the login; when it does not, the page explains how to turn WebSockets on.
// 3. "Connect this phone": when the page is still on the screen a moment after the tap, no app took the link (it
//    is not installed, or too old). The page then says so and opens "Enter as text", and keeps saying so when it
//    looks again (noapp=1 in its address). "Copy text" copies the pairing text.
(function () {
  var hold = false; // a tap on "Connect this phone" is being watched: do not load the page again meanwhile
  var link = document.getElementById("applink");
  var failed = document.getElementById("applink-failed");
  var holder = document.querySelector("[data-refresh]");
  if (holder) {
    var every = Number(holder.getAttribute("data-refresh")) * 1000;
    // while the page explains that no app took the link, the owner reads and copies: it looks again only when it
    // comes back to the screen (from the app, where the text was pasted)
    var reading = function () { return failed && !failed.hidden; };
    setInterval(function () { if (!document.hidden && !hold && !reading()) location.reload(); }, every);
    document.addEventListener("visibilitychange", function () { if (!document.hidden && !hold) location.reload(); });
  }

  var asText = document.getElementById("as-text");
  if (link && failed) {
    var left = false;
    var timer = null;
    var showFailed = function () {
      hold = false;
      failed.hidden = false;
      if (asText) asText.open = true;
      try {
        var u = new URL(location.href);
        u.searchParams.set("noapp", "1");
        history.replaceState(null, "", u.pathname + u.search);
      } catch (e) {}
      failed.scrollIntoView({ block: "start", behavior: "smooth" });
    };
    var check = function () {
      timer = null;
      if (left) { hold = false; return; }
      // a dialog of the browser in front ("Open in Browsarr?", "cannot open the page"): decide when it is gone
      if (!document.hasFocus()) {
        window.addEventListener("focus", function again() {
          window.removeEventListener("focus", again);
          setTimeout(function () { if (!left) showFailed(); else hold = false; }, 600);
        });
        return;
      }
      showFailed();
    };
    document.addEventListener("visibilitychange", function () { if (document.hidden) left = true; });
    window.addEventListener("pagehide", function () { left = true; });
    link.addEventListener("click", function () {
      left = false;
      hold = true;
      if (timer) clearTimeout(timer);
      timer = setTimeout(check, 2500);
    });
  }

  var copy = document.getElementById("copy-text");
  var text = document.getElementById("pairing-text");
  var said = document.getElementById("copy-result");
  if (copy && text) {
    copy.hidden = false;
    var say = function (ok) {
      said.textContent = copy.getAttribute(ok ? "data-copied" : "data-failed");
      said.hidden = false;
      if (!ok) { text.focus(); text.select(); }
    };
    var old = function () {
      text.focus();
      text.select();
      text.setSelectionRange(0, text.value.length);
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) {}
      say(ok);
    };
    copy.addEventListener("click", function () {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text.value).then(function () { say(true); }, old);
      } else {
        old();
      }
    });
  }

  if (document.querySelector("[data-wscheck]")) {
    var checking = document.getElementById("ws-checking");
    var wsFailed = document.getElementById("ws-failed");
    var done = false;
    var fail = function () {
      if (done) return;
      done = true;
      checking.hidden = true;
      wsFailed.hidden = false;
    };
    try {
      var socket = new WebSocket("wss://" + location.host + "/.browsarr-check", "browsarr.check.v1");
      socket.onopen = function () { done = true; location.reload(); };
      socket.onerror = fail;
      socket.onclose = function () { if (!done) fail(); };
    } catch (e) {
      fail();
    }
    setTimeout(fail, 8000);
  }
})();
