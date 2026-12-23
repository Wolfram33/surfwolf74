// Idempotent: fuegt das Style-Element nur ein, wenn es noch fehlt. Existiert <html>
// noch nicht, wartet ein MutationObserver auf das Wurzelelement, damit die Seite
// nicht erst hell aufblitzt.
(function () {
  var STYLE_ID = 'surfwolf-invert-colors';
  var CSS = 'html{filter:invert(1) hue-rotate(180deg)!important}' +
    'img,video,iframe,svg,canvas,embed,object,[style*="background-image"]' +
    '{filter:invert(1) hue-rotate(180deg)!important}';
  function apply() {
    var root = document.head || document.documentElement;
    if (!root) { return false; }
    if (!document.getElementById(STYLE_ID)) {
      var style = document.createElement('style');
      style.id = STYLE_ID;
      style.appendChild(document.createTextNode(CSS));
      root.appendChild(style);
    }
    return true;
  }
  if (apply()) { return; }
  var observer = new MutationObserver(function () {
    if (apply()) { observer.disconnect(); }
  });
  observer.observe(document, { childList: true });
})();
