// iPads show the desktop site and report "Macintosh": tell the server it is an iPhone/iPad, so it gets the
// iOS version of the enrollment profile (iOS 16 rejects the Mac-only settings as "Invalid Profile").
(function () {
  var a = document.getElementById("enrolldl");
  var ua = navigator.userAgent;
  if (a && (/iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && navigator.maxTouchPoints > 1))) {
    a.href += "?device=ios";
  }
})();
