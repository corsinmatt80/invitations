// Verschlüsselt privat/einladung.html mit dem Passwort aus privat/passwort.txt
// und schreibt das Ergebnis nach online/index.html. Aufruf: node build.mjs
import { readFileSync, writeFileSync } from "node:fs";
const { subtle } = crypto;
const here = p => new URL(p, import.meta.url);

const password = readFileSync(here("privat/passwort.txt"), "utf8").trim().toLowerCase();
if (!password) throw new Error("privat/passwort.txt ist leer");

const ITER = 600_000;
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
const key = await subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: ITER }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const data = await subtle.encrypt({ name: "AES-GCM", iv }, key, readFileSync(here("privat/einladung.html")));
const b64 = b => Buffer.from(b).toString("base64");

writeFileSync(here("online/index.html"), `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Nur für dich</title>
<meta property="og:title" content="Nur für dich">
<meta property="og:description" content="Du brauchst das Passwort.">
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; min-height: 100dvh; display: grid; place-items: center; padding: 24px 16px; background: #ffc9d6; color: #4a0d22; text-align: center; font-family: ui-rounded, "SF Pro Rounded", "Arial Rounded MT Bold", Nunito, system-ui, sans-serif; }
  form { width: min(360px, 100%); }
  svg { width: 110px; }
  h1 { margin: 18px 0 8px; font-size: 2.2rem; line-height: 1.1; letter-spacing: -.02em; }
  p { margin: 0 0 22px; min-height: 1.5em; font-size: 1.1rem; line-height: 1.5; }
  input, button { display: block; width: 100%; height: 58px; border: 0; border-radius: 29px; font-family: inherit; font-size: 1.1rem; text-align: center; }
  input { background: #fff6f2; color: inherit; margin-bottom: 12px; padding: 0 22px; }
  button { background: #e8274f; color: #fff; font-weight: 700; cursor: pointer; }
  button:disabled { opacity: .7; }
  :focus-visible { outline: 3px solid #4a0d22; outline-offset: 3px; }
  .wrong svg { animation: shake .4s; }
  @keyframes shake { 25% { transform: translateX(-9px) rotate(-5deg); } 75% { transform: translateX(9px) rotate(5deg); } }
</style>
</head>
<body>
<form id="f">
  <svg viewBox="0 0 110 120" aria-hidden="true"><path d="M30 56V38a25 25 0 0 1 50 0v18" fill="none" stroke="#4a0d22" stroke-width="11"/><rect x="12" y="52" width="86" height="64" rx="16" fill="#e8274f"/><path d="M55 100C42 91 36 85 36 77c0-12 15-13 19-3 4-10 19-9 19 3 0 8-6 14-19 23Z" fill="#fff6f2"/></svg>
  <h1>Nur für dich</h1>
  <p id="m" role="status">Wie lautet das Passwort?</p>
  <input id="p" type="password" aria-label="Passwort" autocomplete="off" autocapitalize="none" required>
  <button id="b">Aufmachen</button>
</form>
<script>
(() => {
  const D = { salt: "${b64(salt)}", iv: "${b64(iv)}", data: "${b64(data)}" };
  const el = id => document.getElementById(id), bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  el("f").onsubmit = async e => {
    e.preventDefault();
    const f = el("f"), b = el("b");
    f.classList.remove("wrong");
    if (!window.crypto?.subtle) { el("m").textContent = "Bitte öffne den Link mit https in einem aktuellen Browser."; return; }
    b.disabled = true;
    let html;
    try {
      const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(el("p").value.trim().toLowerCase()), "PBKDF2", false, ["deriveKey"]);
      const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: bytes(D.salt), iterations: ${ITER} }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      html = new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(D.iv) }, key, bytes(D.data)));
    } catch {
      el("m").textContent = "Das war es nicht. Versuch es nochmal.";
      f.classList.add("wrong");
      b.disabled = false;
      el("p").select();
      return;
    }
    document.open(); document.write(html); document.close();
  };
})();
</script>
</body>
</html>
`);
console.log("online/index.html ist fertig und verschlüsselt.");
