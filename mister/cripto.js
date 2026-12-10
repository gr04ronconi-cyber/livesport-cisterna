/* Area riservata: cifratura dei dati con la password.
   I dati (partite e link dei video) stanno in dati.js solo in forma cifrata (AES-GCM 256,
   chiave ricavata dalla password con PBKDF2-SHA256). Senza password il file è illeggibile,
   anche per chi apre la repository su GitHub. */
var Cripto = (function () {
  var ITER = 250000;
  var enc = new TextEncoder(), dec = new TextDecoder();
  function b64(buf) { var s = '', a = new Uint8Array(buf); for (var i = 0; i < a.length; i++) s += String.fromCharCode(a[i]); return btoa(s); }
  function unb64(str) { var s = atob(str), a = new Uint8Array(s.length); for (var i = 0; i < s.length; i++) a[i] = s.charCodeAt(i); return a; }
  function chiave(password, salt) {
    return crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']).then(function (base) {
      return crypto.subtle.deriveKey({ name: 'PBKDF2', salt: salt, iterations: ITER, hash: 'SHA-256' },
        base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    });
  }
  function apri(pacco, password) {
    return chiave(password, unb64(pacco.salt)).then(function (k) {
      return crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(pacco.iv) }, k, unb64(pacco.dati));
    }).then(function (buf) { return JSON.parse(dec.decode(buf)); });
  }
  function chiudi(oggetto, password) {
    var salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    return chiave(password, salt).then(function (k) {
      return crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, k, enc.encode(JSON.stringify(oggetto)));
    }).then(function (buf) { return { v: 1, salt: b64(salt), iv: b64(iv), dati: b64(buf) }; });
  }
  function file(pacco) {
    return '/* Area riservata Cisterna Lady: dati cifrati.\n' +
      '   Non modificare a mano: si rigenera dalla pagina gestione.html. */\n' +
      'window.DATI = ' + JSON.stringify(pacco) + ';\n';
  }
  return { apri: apri, chiudi: chiudi, file: file, pronto: !!(window.crypto && crypto.subtle) };
})();
