// Passkey login + registration (WebAuthn). Loaded as a file so the page CSP can forbid inline scripts.
(function () {
  "use strict";
  const enc = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const dec = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
  const say = (el, text) => { if (el) { el.textContent = text; el.hidden = !text; } };

  async function post(url, body, csrf) {
    const headers = { "Content-Type": "application/json" };
    if (csrf) headers["X-CSRF-Token"] = csrf;
    const r = await fetch(url, { method: "POST", credentials: "same-origin", headers, body: body ? JSON.stringify(body) : "{}" });
    let data = {};
    try { data = await r.json(); } catch (e) { /* ignore */ }
    if (!r.ok) throw new Error(data.error || ("HTTP " + r.status));
    return data;
  }

  // ---- login ----
  const loginBtn = document.getElementById("passkey-login");
  if (loginBtn) {
    if (!window.PublicKeyCredential) { loginBtn.hidden = true; }
    loginBtn.addEventListener("click", async () => {
      const msg = document.getElementById("passkey-msg");
      say(msg, "");
      try {
        const o = await post("/admin/login/passkey/options");
        o.challenge = dec(o.challenge);
        (o.allowCredentials || []).forEach((c) => { c.id = dec(c.id); });
        const a = await navigator.credentials.get({ publicKey: o });
        const cred = {
          id: a.id, rawId: enc(a.rawId), type: a.type, clientExtensionResults: a.getClientExtensionResults(),
          authenticatorAttachment: a.authenticatorAttachment || undefined,
          response: {
            clientDataJSON: enc(a.response.clientDataJSON), authenticatorData: enc(a.response.authenticatorData),
            signature: enc(a.response.signature), userHandle: a.response.userHandle ? enc(a.response.userHandle) : undefined,
          },
        };
        const r = await post("/admin/login/passkey", cred);
        window.location.href = r.next || "/admin";
      } catch (e) {
        say(msg, e.name === "NotAllowedError" ? "Cancelled." : ("Passkey login failed: " + e.message));
      }
    });
  }

  // ---- add a passkey ----
  const addForm = document.getElementById("passkey-add");
  if (addForm) {
    addForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const msg = document.getElementById("passkey-msg");
      const csrf = addForm.dataset.csrf;
      say(msg, "");
      try {
        const o = await post("/admin/passkeys/options", null, csrf);
        o.challenge = dec(o.challenge);
        o.user.id = dec(o.user.id);
        (o.excludeCredentials || []).forEach((c) => { c.id = dec(c.id); });
        const c = await navigator.credentials.create({ publicKey: o });
        const cred = {
          id: c.id, rawId: enc(c.rawId), type: c.type, clientExtensionResults: c.getClientExtensionResults(),
          authenticatorAttachment: c.authenticatorAttachment || undefined,
          response: {
            clientDataJSON: enc(c.response.clientDataJSON), attestationObject: enc(c.response.attestationObject),
            transports: c.response.getTransports ? c.response.getTransports() : [],
          },
        };
        await post("/admin/passkeys/register", { name: addForm.elements.name.value, credential: cred }, csrf);
        window.location.href = "/admin/passkeys?m=saved";
      } catch (e) {
        say(msg, e.name === "NotAllowedError" ? "Cancelled." : ("Could not add the passkey: " + e.message));
      }
    });
  }
})();
