// Dark / light theme switch (console and MCP chat page; the two copies are kept identical, test-enforced).
// The choice is kept in this browser (localStorage "sg-theme"); without one the system setting decides.
// Loaded in <head> without defer, so the page is drawn in the chosen theme from the first paint.
// No inline code, no HTML sinks: only an attribute, textContent and aria values are set.
(function () {
  'use strict';
  var KEY = 'sg-theme';
  var root = document.documentElement;

  function saved() {
    try {
      var value = window.localStorage.getItem(KEY);
      return value === 'light' || value === 'dark' ? value : null;
    } catch (e) {
      return null; // storage blocked: follow the system setting
    }
  }

  function system() {
    return window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }

  function apply(theme) {
    root.setAttribute('data-theme', theme);
    var next = theme === 'light' ? 'dark' : 'light';
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute('aria-pressed', theme === 'light' ? 'true' : 'false');
      buttons[i].setAttribute('aria-label', 'Switch to the ' + next + ' theme');
      buttons[i].title = 'Switch to the ' + next + ' theme';
      var label = buttons[i].querySelector('.theme-label');
      if (label) label.textContent = theme === 'light' ? 'Light' : 'Dark';
    }
  }

  apply(saved() || system());

  document.addEventListener('DOMContentLoaded', function () {
    apply(root.getAttribute('data-theme') || 'dark');
    document.addEventListener('click', function (ev) {
      var button = ev.target && ev.target.closest ? ev.target.closest('[data-theme-toggle]') : null;
      if (!button) return;
      var next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
      try {
        window.localStorage.setItem(KEY, next);
      } catch (e) {
        // not kept: the switch still applies to this page
      }
      apply(next);
    });
    if (window.matchMedia) {
      var query = window.matchMedia('(prefers-color-scheme: light)');
      var follow = function () { if (!saved()) apply(system()); };
      if (query.addEventListener) query.addEventListener('change', follow);
    }
  });
})();
