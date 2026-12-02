// App Store page: add / remove setting rows (no inline handlers: the CSP only allows scripts from /static)
document.addEventListener("click", function (e) {
  var add = e.target.closest("[data-add-row]");
  if (add) {
    var tbody = add.closest("form").querySelector("tbody");
    var row = document.getElementById("cfgrow").content.cloneNode(true);
    tbody.appendChild(row);
    tbody.lastElementChild.querySelector("input").focus();
    return;
  }
  var del = e.target.closest("[data-del-row]");
  if (del) del.closest("tr").remove();
});
