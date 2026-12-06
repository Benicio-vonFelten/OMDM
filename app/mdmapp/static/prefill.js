// Profile editor: fills the form with the values saved for this profile (then lets the page's own scripts react)
(function () {
  var form = document.getElementById("profform");
  if (!form) return;
  var el = document.getElementById("prefill");
  var data = {};
  try { data = el ? JSON.parse(el.textContent) : {}; } catch (e) { data = {}; }
  var skip = { csrf: 1, ptype: 1, name: 1, description: 1, platform: 1 };
  Object.keys(data).forEach(function (name) {
    if (skip[name]) return;
    var vals = data[name] || [];
    var fields = form.querySelectorAll('[name="' + name.replace(/"/g, "") + '"]');
    fields.forEach(function (f, i) {
      if (f.type === "file" || f.type === "password") return;
      if (f.type === "checkbox" || f.type === "radio") {
        if (f.type === "checkbox" && f.value === undefined) return;
        f.checked = vals.indexOf(f.value) >= 0;
      } else if (f.type === "hidden") {
        if (fields.length === 1 && name === "settings") f.value = vals[0] || f.value;
      } else {
        f.value = vals.length > 1 ? (vals[i] !== undefined ? vals[i] : "") : (vals[0] !== undefined ? vals[0] : "");
      }
    });
  });
  // checkboxes that were unticked are not sent by the browser: untick the ones that belong to a saved form
  if (Object.keys(data).length) {
    form.querySelectorAll('input[type=checkbox][name]').forEach(function (f) {
      if (!(f.name in data)) f.checked = false;
    });
  }
  var sec = document.getElementById("secretsset");
  if (sec) {
    try {
      JSON.parse(sec.textContent).forEach(function (n) {
        form.querySelectorAll('input[type=password][name="' + n + '"]').forEach(function (f) { f.placeholder = "saved - leave empty to keep"; });
      });
    } catch (e) { /* ignore */ }
  }
  // let restrictions.js / vpnform.js update highlighting and visible sections
  form.querySelectorAll("input, select").forEach(function (f) {
    if (f.type === "radio" && !f.checked) return;
    f.dispatchEvent(new Event("change", { bubbles: true }));
  });
})();
