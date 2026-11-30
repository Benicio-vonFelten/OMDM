(function () {
  function apply() {
    var k = document.querySelector('input[name=vpnkind]:checked');
    document.querySelectorAll('fieldset[data-kind]').forEach(function (f) { f.hidden = !k || f.dataset.kind !== k.value; });
  }
  document.querySelectorAll('input[name=vpnkind]').forEach(function (r) { r.addEventListener('change', apply); });
  apply();
})();
