// Per-App VPN page: switch device, search apps, count ticks, refresh the status table while something is open
(function () {
  var device = document.getElementById("padevice");
  if (device) {
    document.getElementById("pago").hidden = true;
    device.addEventListener("change", function () { if (device.value) device.form.submit(); });
  }
  var form = document.getElementById("paform"), filter = document.getElementById("pafilter"),
      count = document.getElementById("pacount"), apple = document.getElementById("paapple");
  if (form && count) form.addEventListener("change", function () {
    var n = form.querySelectorAll("input[name=app]:checked").length;
    count.textContent = n ? n + (n === 1 ? " app ticked" : " apps ticked") : "";
  });
  if (filter) {
    filter.addEventListener("input", function () {
      var q = filter.value.trim().toLowerCase();
      Array.prototype.forEach.call(form.querySelectorAll(".paapp"), function (row) {
        row.hidden = q !== "" && (row.textContent + " " + row.querySelector("input").value).toLowerCase().indexOf(q) < 0;
      });
      if (apple && q) apple.open = !!apple.querySelector(".paapp:not([hidden])");
    });
    filter.addEventListener("keydown", function (e) { if (e.key === "Enter") e.preventDefault(); });
  }
  var until = Date.now() + 6 * 60 * 1000;       // the server stops asking the device after about 5 minutes
  function poll() {
    var box = document.getElementById("pastatus");
    if (!box || box.dataset.pending !== "1" || Date.now() > until) return;
    fetch("/admin/perapp/status?udid=" + encodeURIComponent(box.dataset.udid), { credentials: "same-origin" })
      .then(function (r) { if (!r.ok || r.redirected) throw new Error(); return r.text(); })
      .then(function (html) {
        var fresh = new DOMParser().parseFromString(html, "text/html").getElementById("pastatus");
        if (fresh) box.replaceWith(document.adoptNode(fresh));
        setTimeout(poll, 3000);
      })
      .catch(function () { setTimeout(poll, 10000); });
  }
  setTimeout(poll, 3000);
})();
