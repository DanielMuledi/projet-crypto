// César
function cesar(text, shift) {
  return text.replace(/[a-zA-Z]/g, (c) => {
    const base = c === c.toUpperCase() ? 65 : 97;
    const code = ((c.charCodeAt(0) - base + shift) % 26 + 26) % 26 + base;
    return String.fromCharCode(code);
  });
}

function fromBase64(str) {
  try {
    return atob(str);
  } catch {
    return null;
  }
}

function toBase64(str) {
  return btoa(str);
}

// AES
async function deriveKey(password, salt) {
  const enc = new TextEncoder();
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"]
  );

  return crypto.subtle.deriveKey(
    {
      name: "PBKDF2",
      salt,
      iterations: 100000,
      hash: "SHA-256",
    },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function aesEncrypt(message, password) {
  const enc = new TextEncoder();
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const salt = crypto.getRandomValues(new Uint8Array(16));

  const key = await deriveKey(password, salt);
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv },
    key,
    enc.encode(message)
  );

  const combined = new Uint8Array(salt.byteLength + iv.byteLength + ciphertext.byteLength);
  combined.set(salt, 0);
  combined.set(iv, salt.byteLength);
  combined.set(new Uint8Array(ciphertext), salt.byteLength + iv.byteLength);

  return toBase64(String.fromCharCode(...combined));
}

async function aesDecrypt(cipherbase64, password) {
  const raw = fromBase64(cipherbase64);
  if (!raw) return "Erreur : base64 invalide";

  const data = new Uint8Array([...raw].map((c) => c.charCodeAt(0)));
  const salt = data.slice(0, 16);
  const iv = data.slice(16, 28);
  const ciphertext = data.slice(28);

  const key = await deriveKey(password, salt);
  try {
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      ciphertext
    );
    return new TextDecoder().decode(decrypted);
  } catch {
    return "Erreur : déchiffrement impossible (clé incorrecte ou données corrompues)";
  }
}

// DOM
const cesarInput = document.getElementById("cesarInput");
const cesarShift = document.getElementById("cesarShift");
const cesarOutput = document.getElementById("cesarOutput");

const aesKey = document.getElementById("aesKey");
const aesInput = document.getElementById("aesInput");
const aesOutput = document.getElementById("aesOutput");

document.getElementById("cesarEncrypt").addEventListener("click", () => {
  const shift = Number(cesarShift.value) || 0;
  cesarOutput.value = cesar(cesarInput.value, shift);
});

document.getElementById("cesarDecrypt").addEventListener("click", () => {
  const shift = Number(cesarShift.value) || 0;
  cesarOutput.value = cesar(cesarInput.value, -shift);
});

document.getElementById("aesEncrypt").addEventListener("click", async () => {
  if (!aesKey.value || aesKey.value.length < 16) {
    aesOutput.value = "La clé doit faire au moins 16 caractères";
    return;
  }
  aesOutput.value = "Patientez...";
  aesOutput.value = await aesEncrypt(aesInput.value, aesKey.value);
});

document.getElementById("aesDecrypt").addEventListener("click", async () => {
  if (!aesKey.value || aesKey.value.length < 16) {
    aesOutput.value = "La clé doit faire au moins 16 caractères";
    return;
  }
  aesOutput.value = "Patientez...";
  aesOutput.value = await aesDecrypt(aesInput.value, aesKey.value);
});
