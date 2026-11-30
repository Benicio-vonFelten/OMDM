(function () {
  var f = document.getElementById('rfilter'), ns = document.getElementById('rnosup'), ch = document.getElementById('rchanged');
  if (!f) return;
  function changed(tr) { return (tr.querySelector('input[type=checkbox]').checked ? '1' : '0') !== tr.dataset.default; }
  function apply() {
    var q = f.value.trim().toLowerCase();
    document.querySelectorAll('.rtable tr[data-text]').forEach(function (tr) {
      var c = changed(tr);
      tr.classList.toggle('changed', c);
      var match = (!q || tr.dataset.text.indexOf(q) >= 0) && !(ns.checked && tr.dataset.sup === 'y');
      tr.hidden = ch.checked ? !c : !(match || c);   // your changes always stay visible
    });
  }
  f.addEventListener('input', apply); ns.addEventListener('change', apply); ch.addEventListener('change', apply);
  document.querySelectorAll('.rtable input[type=checkbox]').forEach(function (b) { b.addEventListener('change', apply); });
  apply();
})();
