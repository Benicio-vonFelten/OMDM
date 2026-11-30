(function () {
  var q = document.getElementById('wpq'); if (!q) return;
  var box = document.getElementById('wpresults'), list = document.getElementById('wpselected');
  var hidden = document.getElementById('wpsettings'), empty = document.getElementById('wpempty');
  var chosen = {}, timer = null;
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function save() {
    var arr = Object.keys(chosen).map(function (k) { return { id: k, value: chosen[k].value }; });
    hidden.value = JSON.stringify(arr); empty.hidden = arr.length > 0;
  }
  function label(p, v) {
    if (p.kind === 'enum') { for (var i = 0; i < p.enum.length; i++) if (p.enum[i][0] === v) return v + ' - ' + p.enum[i][1].slice(0, 80); }
    return v;
  }
  function addChosen(p, v) {
    chosen[p.id] = { value: v };
    var old = document.getElementById('wps-' + p.id); if (old) old.remove();
    var li = el('li'); li.id = 'wps-' + p.id;
    li.appendChild(el('b', null, p.title + ' '));
    li.appendChild(el('span', 'pill', p.area + (p.scope === 'User' ? ' · user' : '')));
    li.appendChild(el('span', null, ' = ' + label(p, v) + ' '));
    var x = el('button', 'small grey', 'Remove'); x.type = 'button';
    x.addEventListener('click', function () { delete chosen[p.id]; li.remove(); save(); });
    li.appendChild(x); list.appendChild(li); save();
  }
  function editor(p) {
    var inp;
    if (p.kind === 'enum') {
      inp = el('select'); p.enum.forEach(function (e) { var o = el('option', null, e[0] + ' - ' + e[1].slice(0, 110)); o.value = e[0]; if (e[0] === p.default) o.selected = true; inp.appendChild(o); });
    } else if (p.kind === 'admx') {
      inp = el('select'); [['enabled', 'Enabled'], ['disabled', 'Disabled']].forEach(function (e) { var o = el('option', null, e[1]); o.value = e[0]; inp.appendChild(o); });
    } else if (p.kind === 'bool') {
      inp = el('select'); ['true', 'false'].forEach(function (e) { var o = el('option', null, e); o.value = e; inp.appendChild(o); });
    } else {
      inp = el('input'); inp.value = p.default || '';
      if (p.kind === 'range' || p.kind === 'int') { inp.inputMode = 'numeric'; if (p.min != null) inp.placeholder = p.min + ' - ' + p.max; }
    }
    inp.setAttribute('aria-label', 'Value for ' + p.title);
    return inp;
  }
  var offset = 0;
  function render(results, total, more) {
    if (!more) box.textContent = '';
    var old = document.getElementById('wpmore'); if (old) old.remove();
    if (!results.length && !more) { box.appendChild(el('p', 'note', 'Nothing found.')); return; }
    if (!more) box.appendChild(el('p', 'note', total + (q.value.trim() ? ' matching policies' : ' policies - type to search')));
    results.forEach(function (p) {
      var card = el('div', 'wpitem');
      var h = el('div', 'wphead'); h.appendChild(el('b', null, p.title));
      h.appendChild(el('span', 'pill', p.area)); if (p.scope === 'User') h.appendChild(el('span', 'pill', 'user'));
      if (p.kind === 'admx') h.appendChild(el('span', 'pill', 'Group Policy' + (p.cat ? ': ' + p.cat : '')));
      if (!p.pro) h.appendChild(el('span', 'pill bad', 'not on Pro'));
      card.appendChild(h);
      if (p.desc) card.appendChild(el('div', 'note', p.desc));
      var meta = (p.default ? 'Default: ' + p.default + ' · ' : '') + (p.build ? 'Windows ' + p.build + '+' : '');
      if (meta) card.appendChild(el('div', 'note', meta));
      var row = el('div', 'row'); var inp = editor(p); row.appendChild(inp);
      var b = el('button', 'small', chosen[p.id] ? 'Update' : 'Add'); b.type = 'button';
      b.addEventListener('click', function () { if (String(inp.value).trim() === '' && p.kind !== 'string') return; addChosen(p, String(inp.value).trim()); b.textContent = 'Update'; });
      row.appendChild(b); card.appendChild(row); box.appendChild(card);
    });
    if (offset + results.length < total) {
      var m = el('button', 'small grey', 'Show more (' + (total - offset - results.length) + ' left)'); m.type = 'button'; m.id = 'wpmore';
      m.addEventListener('click', function () { offset += results.length; load(true); });
      box.appendChild(m);
    }
  }
  function load(more) {
    var v = q.value.trim();
    fetch('/admin/winpolicies/search?q=' + encodeURIComponent(v) + '&offset=' + offset, { credentials: 'same-origin' })
      .then(function (r) { return r.json(); }).then(function (d) { render(d.results || [], d.total || 0, more); }).catch(function () {});
  }
  function search() { offset = 0; load(false); }
  q.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(search, 250); });
  q.addEventListener('keydown', function (e) { if (e.key === 'Enter') e.preventDefault(); });
  document.querySelectorAll('.wpchip').forEach(function (c) { c.addEventListener('click', function () { q.value = c.dataset.q; search(); }); });
  search();                                   // whole list right away
})();
