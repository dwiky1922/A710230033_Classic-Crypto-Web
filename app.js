// app.js - implementasi cipher klasik (Caesar, Vigenere, Playfair, Affine, Hill 2x2)
const cipherSelect = document.getElementById('cipher');
const inputText = document.getElementById('inputText');
const keyInput = document.getElementById('key');
const encryptBtn = document.getElementById('encryptBtn');
const decryptBtn = document.getElementById('decryptBtn');
const output = document.getElementById('output');
const clearBtn = document.getElementById('clearBtn');

function onlyLettersUpper(s){
  return s.toUpperCase().replace(/[^A-Z]/g,'');
}

// ---------- CAESAR ----------
function caesarEncrypt(plain, shift){
  plain = onlyLettersUpper(plain);
  shift = ((shift % 26) + 26) % 26;
  return plain.split('').map(ch => String.fromCharCode((ch.charCodeAt(0)-65+shift)%26 + 65)).join('');
}
function caesarDecrypt(ct, shift){
  return caesarEncrypt(ct, -shift);
}

// ---------- VIGENERE ----------
function vigenereEncrypt(plain, key){
  plain = onlyLettersUpper(plain);
  key = onlyLettersUpper(key);
  if(!key) return '';
  let res = '', j=0;
  for(let i=0;i<plain.length;i++){
    const p = plain.charCodeAt(i)-65;
    const k = key.charCodeAt(j % key.length)-65;
    res += String.fromCharCode((p + k) % 26 + 65);
    j++;
  }
  return res;
}
function vigenereDecrypt(ct, key){
  ct = onlyLettersUpper(ct);
  key = onlyLettersUpper(key);
  if(!key) return '';
  let res = '', j=0;
  for(let i=0;i<ct.length;i++){
    const c = ct.charCodeAt(i)-65;
    const k = key.charCodeAt(j % key.length)-65;
    res += String.fromCharCode((c - k + 26) % 26 + 65);
    j++;
  }
  return res;
}

// ---------- PLAYFAIR ----------
function buildPlayfairMatrix(key){
  key = onlyLettersUpper(key).replace(/J/g,'I');
  const used = new Set();
  const mat = [];
  let arr = [];
  for(const ch of key){
    if(!used.has(ch)){ used.add(ch); arr.push(ch); }
  }
  for(let c=0;c<26;c++){
    const ch = String.fromCharCode(65+c);
    if(ch === 'J') continue;
    if(!used.has(ch)){ used.add(ch); arr.push(ch); }
  }
  // arr length 25, build 5x5
  for(let r=0;r<5;r++) mat.push(arr.slice(r*5, r*5+5));
  return mat;
}
function playfairPreprocessText(text, forEncryption=true){
  text = onlyLettersUpper(text).replace(/J/g,'I');
  let out = '';
  for(let i=0;i<text.length;i++){
    const a = text[i];
    const b = text[i+1] ?? '';
    if(forEncryption){
      if(b && a === b){
        out += a + 'X';
      } else if(!b){
        out += a + 'X';
      } else {
        out += a + b;
        i++;
      }
    } else {
      // decrypt expects pairs
      out += a;
    }
  }
  // Ensure even length
  if(out.length % 2 !== 0) out += 'X';
  return out;
}
function findInMatrix(mat, ch){
  for(let r=0;r<5;r++) for(let c=0;c<5;c++) if(mat[r][c] === ch) return [r,c];
  return null;
}
function playfairEncrypt(plain, key){
  const mat = buildPlayfairMatrix(key || 'KEY');
  let text = playfairPreprocessText(plain, true);
  let out = '';
  for(let i=0;i<text.length;i+=2){
    const a = text[i], b = text[i+1];
    const [r1,c1] = findInMatrix(mat,a);
    const [r2,c2] = findInMatrix(mat,b);
    if(r1 === r2){
      out += mat[r1][(c1+1)%5] + mat[r2][(c2+1)%5];
    } else if(c1 === c2){
      out += mat[(r1+1)%5][c1] + mat[(r2+1)%5][c2];
    } else {
      out += mat[r1][c2] + mat[r2][c1];
    }
  }
  return out;
}
function playfairDecrypt(ct, key){
  const mat = buildPlayfairMatrix(key || 'KEY');
  const text = onlyLettersUpper(ct).replace(/J/g,'I');
  let out = '';
  for(let i=0;i<text.length;i+=2){
    const a = text[i], b = text[i+1];
    const [r1,c1] = findInMatrix(mat,a);
    const [r2,c2] = findInMatrix(mat,b);
    if(r1 === r2){
      out += mat[r1][(c1+4)%5] + mat[r2][(c2+4)%5];
    } else if(c1 === c2){
      out += mat[(r1+4)%5][c1] + mat[(r2+4)%5][c2];
    } else {
      out += mat[r1][c2] + mat[r2][c1];
    }
  }
  return out;
}

// ---------- AFFINE ----------
function egcd(a,b){
  if(b===0) return [a,1,0];
  const [g,x1,y1] = egcd(b, a % b);
  return [g, y1, x1 - Math.floor(a/b) * y1];
}
function modInverse(a, m){
  const [g, x] = (() => {
    const res = egcd(a,m);
    return [res[0], res[1]];
  })();
  if(g !== 1) return null;
  return ((x % m) + m) % m;
}
function affineEncrypt(plain, a, b){
  plain = onlyLettersUpper(plain);
  let out = '';
  for(const ch of plain){
    const x = ch.charCodeAt(0)-65;
    out += String.fromCharCode(((a*x + b) % 26 + 26) % 26 + 65);
  }
  return out;
}
function affineDecrypt(ct, a, b){
  const inv = modInverse(a, 26);
  if(inv === null) return null;
  let out = '';
  for(const ch of onlyLettersUpper(ct)){
    const y = ch.charCodeAt(0)-65;
    out += String.fromCharCode(((inv * (y - b)) % 26 + 26) % 26 + 65);
  }
  return out;
}

// ---------- HILL (2x2) ----------
function parseHillKey(str){
  const parts = str.split(',').map(s=>parseInt(s.trim(),10));
  if(parts.length !== 4 || parts.some(x=>Number.isNaN(x))) return null;
  return parts;
}
function det2(mat){ // mat: [a,b,c,d]
  return (mat[0]*mat[3] - mat[1]*mat[2]);
}
function mod(n,m){ return ((n % m) + m) % m; }
function invMatrix2(mat){ // returns inverse mod26 or null
  const d = det2(mat);
  const detInv = modInverse(mod(d,26),26);
  if(detInv === null) return null;
  // inverse of [[a,b],[c,d]] = (1/det)*[[d,-b],[-c,a]]
  return [
    mod(detInv * mat[3],26),
    mod(detInv * -mat[1],26),
    mod(detInv * -mat[2],26),
    mod(detInv * mat[0],26),
  ];
}
function hillEncrypt(plain, keyArr){
  plain = onlyLettersUpper(plain);
  if(plain.length % 2 !== 0) plain += 'X';
  let out = '';
  for(let i=0;i<plain.length;i+=2){
    const p1 = plain.charCodeAt(i)-65;
    const p2 = plain.charCodeAt(i+1)-65;
    const c1 = mod(keyArr[0]*p1 + keyArr[1]*p2, 26);
    const c2 = mod(keyArr[2]*p1 + keyArr[3]*p2, 26);
    out += String.fromCharCode(c1+65) + String.fromCharCode(c2+65);
  }
  return out;
}
function hillDecrypt(ct, keyArr){
  ct = onlyLettersUpper(ct);
  if(ct.length % 2 !== 0) ct += 'X';
  const inv = invMatrix2(keyArr);
  if(!inv) return null;
  let out = '';
  for(let i=0;i<ct.length;i+=2){
    const c1 = ct.charCodeAt(i)-65;
    const c2 = ct.charCodeAt(i+1)-65;
    const p1 = mod(inv[0]*c1 + inv[1]*c2, 26);
    const p2 = mod(inv[2]*c1 + inv[3]*c2, 26);
    out += String.fromCharCode(p1+65) + String.fromCharCode(p2+65);
  }
  return out;
}

// ---------- UI Handlers ----------
function getKeyValuesFor(cipher){
  const raw = keyInput.value.trim();
  if(cipher === 'caesar'){
    const n = parseInt(raw,10);
    return isNaN(n) ? null : n;
  } else if(cipher === 'vigenere'){
    return raw || null;
  } else if(cipher === 'playfair'){
    return raw || 'KEY';
  } else if(cipher === 'affine'){
    const parts = raw.split(',').map(s=>parseInt(s.trim(),10));
    if(parts.length !== 2 || parts.some(x=>Number.isNaN(x))) return null;
    return parts;
  } else if(cipher === 'hill'){
    const arr = parseHillKey(raw);
    return arr;
  }
  return null;
}

function showError(msg){
  output.value = 'ERROR: ' + msg;
}

encryptBtn.onclick = ()=>{
  const cipher = cipherSelect.value;
  const text = inputText.value || '';
  const keyVal = getKeyValuesFor(cipher);
  if(keyVal === null){
    showError('Kunci tidak valid untuk cipher yang dipilih.');
    return;
  }
  try{
    let res = '';
    if(cipher === 'caesar'){
      res = caesarEncrypt(text, keyVal);
    } else if(cipher === 'vigenere'){
      res = vigenereEncrypt(text, keyVal);
    } else if(cipher === 'playfair'){
      res = playfairEncrypt(text, keyVal);
    } else if(cipher === 'affine'){
      const [a,b] = keyVal;
      if(egcd(a,26)[0] !== 1){ showError('Nilai a harus coprime dengan 26 (gcd(a,26)=1).'); return; }
      res = affineEncrypt(text, a, b);
    } else if(cipher === 'hill'){
      const arr = keyVal;
      if(invMatrix2(arr) === null){ showError('Matriks kunci Hill tidak invertible modulo 26.'); return; }
      res = hillEncrypt(text, arr);
    }
    output.value = res;
  }catch(e){
    showError(e.message || String(e));
  }
};

decryptBtn.onclick = ()=>{
  const cipher = cipherSelect.value;
  const text = inputText.value || '';
  const keyVal = getKeyValuesFor(cipher);
  if(keyVal === null){
    showError('Kunci tidak valid untuk cipher yang dipilih.');
    return;
  }
  try{
    let res = '';
    if(cipher === 'caesar'){
      res = caesarDecrypt(text, keyVal);
    } else if(cipher === 'vigenere'){
      res = vigenereDecrypt(text, keyVal);
    } else if(cipher === 'playfair'){
      res = playfairDecrypt(text, keyVal);
    } else if(cipher === 'affine'){
      const [a,b] = keyVal;
      if(egcd(a,26)[0] !== 1){ showError('Nilai a harus coprime dengan 26 (gcd(a,26)=1).'); return; }
      res = affineDecrypt(text, a, b);
      if(res === null) showError('Affine: modular inverse tidak ada.');
    } else if(cipher === 'hill'){
      const arr = keyVal;
      if(invMatrix2(arr) === null){ showError('Matriks kunci Hill tidak invertible modulo 26.'); return; }
      res = hillDecrypt(text, arr);
      if(res === null) showError('Hill: matriks kunci tidak invertible mod26.');
    }
    output.value = res;
  }catch(e){
    showError(e.message || String(e));
  }
};

clearBtn.onclick = ()=>{
  inputText.value = '';
  keyInput.value = '';
  output.value = '';
};
