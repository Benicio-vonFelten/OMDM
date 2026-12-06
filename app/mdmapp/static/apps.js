// Device page: tick several apps and remove them together
(function () {
  var form = document.getElementById("appsform");
  if (!form) return;
  var all = document.getElementById("appsall"), count = document.getElementById("appscount"),
      btn = document.getElementById("appsremove");
  var boxes = function () { return Array.prototype.slice.call(form.querySelectorAll("input.appsel")); };
  function update() {
    var n = boxes().filter(function (b) { return b.checked; }).length, total = boxes().length;
    count.textContent = n ? n + (n === 1 ? " app selected" : " apps selected") : "";
    btn.disabled = n === 0;
    all.checked = n > 0 && n === total;
    all.indeterminate = n > 0 && n < total;
  }
  all.addEventListener("change", function () { boxes().forEach(function (b) { b.checked = all.checked; }); update(); });
  form.addEventListener("change", function (e) { if (e.target.classList.contains("appsel")) update(); });
  form.addEventListener("submit", function (e) {
    var only = e.submitter && e.submitter.name === "only";
    var n = only ? 1 : boxes().filter(function (b) { return b.checked; }).length;
    if (!window.confirm(n === 1 ? "Remove this app from the device?" : "Remove " + n + " apps from the device?")) e.preventDefault();
  });
  update();
})();
