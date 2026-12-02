'use strict';

document.addEventListener('DOMContentLoaded', function () {
  var prefersReducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  // ── 1. Auto-dismiss alerts after 5 seconds ─────────────────────────────────
  var alerts = document.querySelectorAll('.alert.alert-dismissible');
  alerts.forEach(function (alert) {
    setTimeout(function () {
      var bsAlert = bootstrap.Alert.getOrCreateInstance(alert);
      if (bsAlert) bsAlert.close();
    }, 5000);
  });

  // ── 2. Confirmation dialogs ────────────────────────────────────────────────
  document.querySelectorAll('[data-confirm]').forEach(function (el) {
    el.addEventListener('click', function (e) {
      if (!confirm(el.getAttribute('data-confirm'))) {
        e.preventDefault();
      }
    });
  });

  // ── 3. CSRF token injector for JavaScript fetch calls ──────────────────────
  var csrfMeta = document.querySelector('meta[name="csrf-token"]');
  if (csrfMeta) {
    var csrfToken = csrfMeta.getAttribute('content');
    var originalFetch = window.fetch;
    window.fetch = function (url, options) {
      options = options || {};
      if (options.method && options.method.toUpperCase() !== 'GET') {
        options.headers = options.headers || {};
        options.headers['X-CSRFToken'] = csrfToken;
      }
      return originalFetch(url, options);
    };
  }

  // ── 4. Single Password Visibility Toggle (Login, Register, Change PW) ─────
  document.querySelectorAll('.sv-pw-toggle[data-pw-target]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var targetId = btn.getAttribute('data-pw-target');
      var input = document.getElementById(targetId);
      var icon = btn.querySelector('i');
      if (!input || !icon) return;

      if (input.type === 'password') {
        input.type = 'text';
        icon.classList.remove('bi-eye');
        icon.classList.add('bi-eye-slash');
        btn.setAttribute('aria-label', 'Hide password');
        btn.setAttribute('aria-pressed', 'true');
      } else {
        input.type = 'password';
        icon.classList.remove('bi-eye-slash');
        icon.classList.add('bi-eye');
        btn.setAttribute('aria-label', 'Show password');
        btn.setAttribute('aria-pressed', 'false');
      }
    });
  });

  // ── 5. Pause Background Animations When Tab Is Hidden ──────────────────────
  function handleVisibilityChange() {
    if (document.hidden) {
      document.body.classList.add('sv-anim-paused');
    } else {
      document.body.classList.remove('sv-anim-paused');
    }
  }
  document.addEventListener('visibilitychange', handleVisibilityChange);

  // ── 6. Glass Navbar Scroll Shadow ──────────────────────────────────────────
  var navbar = document.querySelector('.navbar');
  if (navbar) {
    window.addEventListener('scroll', function () {
      if (window.scrollY > 12) {
        navbar.classList.add('is-scrolled');
      } else {
        navbar.classList.remove('is-scrolled');
      }
    }, { passive: true });
  }

  // ── 7. Card Spotlight Mouse-Follow Effect ──────────────────────────────────
  if (!prefersReducedMotion) {
    var spotlightCards = document.querySelectorAll('.card, .feature-card');
    spotlightCards.forEach(function (card) {
      card.addEventListener('mousemove', function (e) {
        var rect = card.getBoundingClientRect();
        var x = e.clientX - rect.left;
        var y = e.clientY - rect.top;
        card.style.setProperty('--mouse-x', x + 'px');
        card.style.setProperty('--mouse-y', y + 'px');
      }, { passive: true });
    });
  }

  // ── 8. Dashed Drop-Zone Drag Highlight ─────────────────────────────────────
  document.querySelectorAll('.sv-dropzone').forEach(function (zone) {
    zone.addEventListener('dragover', function () {
      zone.classList.add('is-dragover');
    });
    zone.addEventListener('dragleave', function () {
      zone.classList.remove('is-dragover');
    });
    zone.addEventListener('drop', function () {
      zone.classList.remove('is-dragover');
    });
  });

  // ── 9. Dashboard Stats Count-Up Animation ──────────────────────────────────
  if (!prefersReducedMotion && 'IntersectionObserver' in window) {
    var statElements = document.querySelectorAll('.sv-stat-value');
    var statObserver = new IntersectionObserver(function (entries, observer) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var targetEl = entry.target;
        var rawText = targetEl.textContent.trim();
        var targetNum = parseInt(rawText, 10);

        if (!isNaN(targetNum) && String(targetNum) === rawText && targetNum > 0) {
          var start = 0;
          var duration = 850;
          var startTime = null;

          function animateCount(timestamp) {
            if (!startTime) startTime = timestamp;
            var progress = Math.min((timestamp - startTime) / duration, 1);
            var ease = 1 - Math.pow(1 - progress, 3);
            targetEl.textContent = Math.floor(ease * (targetNum - start) + start);

            if (progress < 1) {
              requestAnimationFrame(animateCount);
            } else {
              targetEl.textContent = targetNum;
            }
          }
          requestAnimationFrame(animateCount);
        }
        observer.unobserve(targetEl);
      });
    }, { threshold: 0.25 });

    statElements.forEach(function (el) {
      statObserver.observe(el);
    });
  }

  // ── 10. Viewport Scroll Reveal ─────────────────────────────────────────────
  if (!prefersReducedMotion && 'IntersectionObserver' in window) {
    var revealElements = document.querySelectorAll('.card, .table-responsive, .feature-card');
    revealElements.forEach(function (el) {
      el.classList.add('reveal-on-scroll');
    });

    var revealObserver = new IntersectionObserver(function (entries, observer) {
      entries.forEach(function (entry) {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-revealed');
          observer.unobserve(entry.target);
        }
      });
    }, { threshold: 0.08, rootMargin: '0px 0px -24px 0px' });

    revealElements.forEach(function (el) {
      revealObserver.observe(el);
    });
  }
});
