// The page's only script.
// 1. While a page waits for a phone (or for an answer to be carried out) it looks again every few seconds, and at
//    once when it comes back to the screen (a browser in the background does not run the plain refresh). Without
//    the script the page still refreshes itself and has a button for it.
// 2. Through a reverse proxy: it opens one WebSocket through the same proxy. When that comes through, the page is
//    loaded again and shows the login; when it does not, the page explains how to turn WebSockets on.
(function () {
  var holder = document.querySelector("[data-refresh]");
  if (holder) {
    var every = Number(holder.getAttribute("data-refresh")) * 1000;
    setInterval(function () { if (!document.hidden) location.reload(); }, every);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) location.reload(); });
  }
  if (document.querySelector("[data-wscheck]")) {
    var checking = document.getElementById("ws-checking");
    var failed = document.getElementById("ws-failed");
    var done = false;
    var fail = function () {
      if (done) return;
      done = true;
      checking.hidden = true;
      failed.hidden = false;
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
