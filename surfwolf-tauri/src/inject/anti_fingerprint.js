// Strikter Modus: vereinheitlicht Merkmale, an denen Webseiten ein Geraet wiedererkennen.
(function () {
  function fix(target, name, value) {
    try { Object.defineProperty(target, name, { value: value, writable: false }); } catch (error) { /* gesperrt */ }
  }
  fix(screen, 'width', 1920);
  fix(screen, 'height', 1080);
  fix(screen, 'availWidth', 1920);
  fix(screen, 'availHeight', 1040);
  fix(screen, 'colorDepth', 24);
  fix(screen, 'pixelDepth', 24);
  fix(navigator, 'language', 'en-US');
  fix(navigator, 'languages', ['en-US', 'en']);
  fix(navigator, 'platform', 'Win32');
  fix(navigator, 'hardwareConcurrency', 4);
  if ('deviceMemory' in navigator) { fix(navigator, 'deviceMemory', 8); }
  Date.prototype.getTimezoneOffset = function () { return 0; };

  if (window.WebGLRenderingContext) {
    var getParameter = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function (parameter) {
      if (parameter === 37445) { return 'Intel Inc.'; }
      if (parameter === 37446) { return 'Intel Iris OpenGL Engine'; }
      return getParameter.call(this, parameter);
    };
  }

  // Leichtes Rauschen macht den Canvas-Fingerabdruck bei jedem Aufruf anders.
  var toDataURL = HTMLCanvasElement.prototype.toDataURL;
  HTMLCanvasElement.prototype.toDataURL = function () {
    try {
      var context = this.getContext('2d');
      if (context && this.width && this.height) {
        var image = context.getImageData(0, 0, this.width, this.height);
        for (var i = 0; i < image.data.length; i += 4) {
          image.data[i] = image.data[i] + Math.floor(Math.random() * 2);
        }
        context.putImageData(image, 0, 0);
      }
    } catch (error) { /* fremde Bilddaten im Canvas: unveraendert ausgeben */ }
    return toDataURL.apply(this, arguments);
  };

  var AudioContextClass = window.AudioContext || window.webkitAudioContext;
  if (AudioContextClass) {
    var createAnalyser = AudioContextClass.prototype.createAnalyser;
    AudioContextClass.prototype.createAnalyser = function () {
      var analyser = createAnalyser.call(this);
      var getFloatFrequencyData = analyser.getFloatFrequencyData;
      analyser.getFloatFrequencyData = function (array) {
        getFloatFrequencyData.call(this, array);
        for (var i = 0; i < array.length; i++) { array[i] = array[i] + Math.random() * 0.0001; }
      };
      return analyser;
    };
  }

  if ('getBattery' in navigator) { navigator.getBattery = undefined; }
  if ('getGamepads' in navigator) { navigator.getGamepads = function () { return []; }; }
  if (navigator.mediaDevices && navigator.mediaDevices.enumerateDevices) {
    navigator.mediaDevices.enumerateDevices = function () { return Promise.resolve([]); };
  }
})();
