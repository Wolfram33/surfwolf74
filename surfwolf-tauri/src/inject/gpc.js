// Global Privacy Control: signalisiert Webseiten den Widerspruch gegen Datenweitergabe.
(function () {
  try {
    Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {
      get: function () { return true; },
      configurable: true
    });
  } catch (error) { /* Eigenschaft bereits gesperrt: Seite bleibt unveraendert nutzbar */ }
})();
