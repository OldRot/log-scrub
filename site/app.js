/* log-scrub site interactions */
(function () {
  'use strict';

  // Mobile nav
  const toggle = document.querySelector('.nav-toggle');
  const links = document.querySelector('.nav-links');
  if (toggle && links) {
    toggle.addEventListener('click', () => links.classList.toggle('open'));
    links.querySelectorAll('a').forEach(a => a.addEventListener('click', () => links.classList.remove('open')));
  }

  // Copy to clipboard
  function copyText(text, btn) {
    const done = () => {
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      btn.classList.add('copied');
      setTimeout(() => { btn.textContent = prev; btn.classList.remove('copied'); }, 1600);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallback(text, done));
    } else { fallback(text, done); }
  }
  function fallback(text, done) {
    const ta = document.createElement('textarea');
    ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
    document.body.appendChild(ta); ta.select();
    try { document.execCommand('copy'); done(); } catch (e) {}
    document.body.removeChild(ta);
  }
  document.querySelectorAll('[data-copy]').forEach(btn => {
    btn.addEventListener('click', () => {
      const src = btn.getAttribute('data-copy');
      const el = document.querySelector(src);
      const text = el ? el.textContent.trim() : btn.getAttribute('data-copy-text') || '';
      copyText(text, btn);
    });
  });

  // Tabs
  document.querySelectorAll('.tabs').forEach(tabs => {
    const btns = tabs.querySelectorAll('.tab');
    const panels = tabs.querySelectorAll('.tabpanel');
    btns.forEach((b, i) => {
      b.addEventListener('click', () => {
        btns.forEach(x => x.setAttribute('aria-selected', 'false'));
        panels.forEach(p => p.classList.remove('active'));
        b.setAttribute('aria-selected', 'true');
        if (panels[i]) panels[i].classList.add('active');
      });
    });
  });

  // Waitlist (local only, no backend)
  document.querySelectorAll('.waitlist').forEach(form => {
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      const input = form.querySelector('input');
      const msg = form.parentElement.querySelector('.waitlist-msg');
      const v = input.value.trim();
      if (!v || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) {
        if (msg) msg.textContent = 'Please enter a valid email.';
        return;
      }
      try { localStorage.setItem('log-scrub-waitlist', v); } catch (e) {}
      if (msg) msg.textContent = 'Thanks — noted locally. We will not email you; this demo stores nothing server-side.';
      input.value = '';
    });
  });

  // Scroll reveal
  const io = ('IntersectionObserver' in window) ? new IntersectionObserver((entries) => {
    entries.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } });
  }, { threshold: 0.12 }) : null;
  document.querySelectorAll('.reveal').forEach(el => { if (io) io.observe(el); else el.classList.add('in'); });

  // Animated terminal demo
  const term = document.getElementById('term-body');
  if (term) {
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    // Synthetic demo tokens are assembled at runtime so no live-looking token is stored in source.
    const FX = {
      aws: 'AKIA' + 'IOSFODNN7EXAMPLE',
      ghp: 'ghp_' + 'abcdefghijklmnopqrstuvwxyz0123456789',
      jwt: 'eyJ' + 'hbGciOiJIUzI1NiJ9.' + 'eyJ' + 'zdWIiOiIxMjM0NTY3ODkwIn0.' + 'dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
    };
    const lines = [
      { raw: 'user alice@example.com ip 192.168.1.10', scrub: 'user [REDACTED_EMAIL] ip [REDACTED_IP]' },
      { raw: 'aws ' + FX.aws, scrub: 'aws [REDACTED_AWS_KEY]' },
      { raw: FX.ghp, scrub: '[REDACTED_TOKEN]' },
      { raw: 'card 4111 1111 1111 1111', scrub: 'card [REDACTED_CC]' },
      { raw: 'jwt ' + FX.jwt, scrub: 'jwt [REDACTED_JWT]' },
      { raw: 'phone +90 555 123 4567', scrub: 'phone [REDACTED_PHONE]' },
    ];
    let count = 0;
    const status = document.getElementById('term-count');
    function addLine(item) {
      const div = document.createElement('div');
      div.className = 'term-line show';
      const rawSpan = document.createElement('span');
      rawSpan.textContent = '$ ' + item.raw;
      // highlight secrets (whole raw treated as secret-ish) -> mark token portion
      div.appendChild(rawSpan);
      term.appendChild(div);
      term.scrollTop = term.scrollHeight;
      setTimeout(() => {
        const scrubbed = document.createElement('div');
        scrubbed.className = 'term-line show';
        scrubbed.innerHTML = '  \u2192 ' + escapeHtml(item.scrub).replace(/\[REDACTED_[A-Z_]+\]/g, m => '<span class="redacted">' + m + '</span>');
        // remove raw line? keep both for before/after
        term.appendChild(scrubbed);
        term.scrollTop = term.scrollHeight;
        count++;
        if (status) status.textContent = count + ' redacted';
      }, reduce ? 0 : 700);
    }
    function escapeHtml(s) { return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
    function run() {
      term.innerHTML = '';
      count = 0;
      if (status) status.textContent = '0 redacted';
      let i = 0;
      const step = () => {
        if (i >= lines.length) {
          setTimeout(() => { if (!reduce) run(); }, 2600);
          return;
        }
        addLine(lines[i]);
        i++;
        setTimeout(step, reduce ? 200 : 1500);
      };
      step();
    }
    run();
  }
})();
