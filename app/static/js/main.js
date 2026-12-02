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

  // ── 4. Dashboard Stats Count-Up Animation ──────────────────────────────────
  if (!prefersReducedMotion && 'IntersectionObserver' in window) {
    var statElements = document.querySelectorAll('.card .fs-2.fw-bold, .card .fs-4.fw-bold');
    var statObserver = new IntersectionObserver(function (entries, observer) {
      entries.forEach(function (entry) {
        if (!entry.isIntersecting) return;
        var targetEl = entry.target;
        var rawText = targetEl.textContent.trim();
        var targetNum = parseInt(rawText, 10);

        if (!isNaN(targetNum) && targetNum > 0) {
          var start = 0;
          var duration = 850;
          var startTime = null;

          function animateCount(timestamp) {
            if (!startTime) startTime = timestamp;
            var progress = Math.min((timestamp - startTime) / duration, 1);
            // Ease-out cubic: 1 - pow(1 - progress, 3)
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

  // ── 5. Viewport Scroll Reveal ──────────────────────────────────────────────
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
    }, { threshold: 0.1, rootMargin: '0px 0px -40px 0px' });

    revealElements.forEach(function (el) {
      revealObserver.observe(el);
    });
  }
});
