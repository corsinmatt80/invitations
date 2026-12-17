// Verschlüsselt privat/einladung.html mit dem Passwort aus privat/passwort.txt
// und schreibt das Ergebnis nach docs/index.html. Aufruf: node build.mjs
import { readFileSync, writeFileSync } from "node:fs";
const { subtle } = crypto;
const here = p => new URL(p, import.meta.url);

const password = readFileSync(here("privat/passwort.txt"), "utf8").trim().toLowerCase();
if (!password) throw new Error("privat/passwort.txt ist leer");

// Weltkarte (Natural Earth, gemeinfrei) in die Seite einsetzen
const page = readFileSync(here("privat/einladung.html"), "utf8")
  .replace("<!--KARTE-->", () => readFileSync(here("assets/weltkarte.svg"), "utf8"));

const ITER = 600_000;
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveKey"]);
const key = await subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt, iterations: ITER }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const data = await subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(page));
const b64 = b => Buffer.from(b).toString("base64");

writeFileSync(here("docs/index.html"), `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>nur für eu</title>
<meta property="og:title" content="nur für eu">
<meta property="og:description" content="wo hend miar s erst mol zäma gessa?">
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; min-height: 100dvh; display: grid; place-items: center; padding: 24px 16px; background: #ffd977; color: #3b1730; text-align: center; font-family: ui-rounded, "SF Pro Rounded", "Arial Rounded MT Bold", Nunito, system-ui, sans-serif; }
  form { width: min(360px, 100%); }
  svg { width: 110px; }
  h1 { margin: 18px 0 8px; font-size: 2.2rem; line-height: 1.1; letter-spacing: -.02em; }
  p { margin: 0 0 22px; min-height: 1.5em; font-size: 1.1rem; line-height: 1.5; }
  input, button { display: block; width: 100%; height: 58px; border: 0; border-radius: 29px; font-family: inherit; font-size: 1.1rem; text-align: center; }
  input { background: #fffaf0; color: inherit; margin-bottom: 12px; padding: 0 22px; }
  button { background: #cf3521; color: #fff; font-weight: 700; cursor: pointer; }
  button:disabled { opacity: .7; }
  :focus-visible { outline: 3px solid #3b1730; outline-offset: 3px; }
  .wrong svg { animation: shake .4s; }
  @keyframes shake { 25% { transform: translateX(-9px) rotate(-5deg); } 75% { transform: translateX(9px) rotate(5deg); } }
</style>
</head>
<body>
<form id="f">
  <svg viewBox="0 0 110 120" aria-hidden="true"><path d="M30 56V38a25 25 0 0 1 50 0v18" fill="none" stroke="#3b1730" stroke-width="11"/><rect x="12" y="52" width="86" height="64" rx="16" fill="#cf3521"/><circle cx="55" cy="78" r="9" fill="#fffaf0"/><path d="M55 80v17" stroke="#fffaf0" stroke-width="8" stroke-linecap="round"/></svg>
  <h1>nur für eu</h1>
  <p id="m" role="status">wo hend miar s erst mol zäma gessa?</p>
  <input id="p" type="text" aria-label="Antwort" autocomplete="off" autocapitalize="none" autocorrect="off" spellcheck="false" required>
  <button id="b">ufmacha</button>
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
      // Gross/klein ist egal, und auch ein ganzer Satz mit dem richtigen Wort zählt
      const words = el("p").value.toLowerCase().split(/[^\\p{L}\\p{N}]+/u).filter(Boolean);
      for (const guess of new Set([...words.slice(-6).reverse(), el("p").value.trim().toLowerCase()])) {
        const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(guess), "PBKDF2", false, ["deriveKey"]);
        const key = await crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: bytes(D.salt), iterations: ${ITER} }, base, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
        try { html = new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv: bytes(D.iv) }, key, bytes(D.data))); break; } catch {}
      }
      if (!html) throw 0;
    } catch {
      el("m").textContent = "falsch, nomol!";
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
console.log("docs/index.html ist fertig und verschlüsselt.");
