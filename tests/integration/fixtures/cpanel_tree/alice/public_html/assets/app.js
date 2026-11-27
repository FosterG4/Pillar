// Clean front-end asset for the Pillar integration fixture tree.
(function () {
  'use strict';

  function greet(name) {
    return 'Hello, ' + name + '!';
  }

  document.addEventListener('DOMContentLoaded', function () {
    var el = document.getElementById('greeting');
    if (el) {
      el.textContent = greet('visitor');
    }
  });
})();
