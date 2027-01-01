const ITERATIONS = 390000;
const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const $ = (id) => document.getElementById(id);
const message = $("message");
const password = $("password");
const output = $("output");
const status = $("status");

function setStatus(text, error = false) {
  status.textContent = text;
  status.classList.toggle("error", error);
}
function toBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function fromBase64(value) {
  let binary;
  try { binary = atob(value.trim()); } catch { throw new Error("Message is not valid Base64."); }
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}
async function deriveKey(secret, salt) {
  if (!secret) throw new Error("Enter a password first.");
  const material = await crypto.subtle.importKey("raw", encoder.encode(secret), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt, iterations: ITERATIONS, hash: "SHA-256" },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]
  );
}
async function encrypt(plain, secret) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(secret, salt);
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, key, encoder.encode(plain)));
  const packed = new Uint8Array(salt.length + nonce.length + encrypted.length);
  packed.set(salt, 0); packed.set(nonce, 16); packed.set(encrypted, 28);
  return toBase64(packed);
}
async function decrypt(token, secret) {
  const packed = fromBase64(token);
  if (packed.length < 44) throw new Error("Message is too short or truncated.");
  const salt = packed.slice(0, 16), nonce = packed.slice(16, 28), ciphertext = packed.slice(28);
  const key = await deriveKey(secret, salt);
  try {
    const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, key, ciphertext);
    return decoder.decode(plain);
  } catch {
    throw new Error("Decryption failed: wrong password or modified message.");
  }
}
async function run(operation) {
  const buttons = [$("encrypt"), $("decrypt")];
  buttons.forEach((button) => button.disabled = true);
  setStatus("Deriving key and processing locally…");
  try {
    const result = operation === "encrypt"
      ? await encrypt(message.value, password.value)
      : await decrypt(message.value, password.value);
    output.textContent = result;
    setStatus(operation === "encrypt" ? "Encrypted successfully." : "Decrypted successfully.");
  } catch (error) {
    setStatus(error.message || "Operation failed.", true);
  } finally {
    buttons.forEach((button) => button.disabled = false);
  }
}
$("encrypt").addEventListener("click", () => run("encrypt"));
$("decrypt").addEventListener("click", () => run("decrypt"));
$("clear").addEventListener("click", () => { message.value = ""; output.textContent = "Your result will appear here."; $("char-count").textContent = "0 characters"; setStatus("Cleared."); });
$("copy").addEventListener("click", async () => {
  const value = output.textContent;
  if (!value || value === "Your result will appear here.") return setStatus("There is no output to copy.", true);
  try { await navigator.clipboard.writeText(value); setStatus("Output copied to clipboard."); }
  catch { setStatus("Clipboard access was denied by your browser.", true); }
});
$("toggle-password").addEventListener("click", () => {
  const visible = password.type === "text";
  password.type = visible ? "password" : "text";
  $("toggle-password").textContent = visible ? "Show" : "Hide";
});
message.addEventListener("input", () => $("char-count").textContent = message.value.length + " characters");
if (!window.isSecureContext || !crypto?.subtle) {
  setStatus("Web Crypto requires HTTPS or localhost in a supported browser.", true);
  $("encrypt").disabled = $("decrypt").disabled = true;
}
