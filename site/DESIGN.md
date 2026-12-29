# Design — log-scrub site

## Aesthetic direction

Warm paper/ink dossier. Off-white paper canvas (`#f3ede2`) with ink text, a black "redaction bar" motif for emphasis, and a signal-orange accent (`#d9541a`) for CTAs and focus. Evokes a declassified document rather than a generic dark-blue SaaS template.

## Typography

- Headings: Georgia serif (system stack) — editorial, trustworthy.
- Body: system sans (Segoe UI / Helvetica Neue / Arial).
- Code/terminal/mono: Cascadia Code / Consolas / Menlo (system).
- No web fonts (offline, no CDN).

## Color tokens

See `:root` in styles.css. Key: `--paper`, `--ink`, `--muted`, `--rule`, `--bar`, `--accent`, `--good`, `--warn`.

## Layout & spacing

- Max content width 1120px, 24px gutters.
- Section padding 72px vertical.
- Responsive breakpoints: 900px (hero/features), 760px (nav/problem), 560px (features).

## Motion

- Scroll reveal via IntersectionObserver (fade + 16px translate).
- Animated terminal demo loops; respects `prefers-reduced-motion` (disables animation, instant).
- Smooth scroll disabled under reduced motion.

## Accessibility

- `:focus-visible` 3px orange outline.
- Semantic landmarks, `aria-selected` tabs, `aria-live` terminal.
- Mobile nav toggle with aria-label/expanded (static; JS toggles class).

## Conversion rationale

Single primary CTA "See usage" anchors to CLI tabs; install command copy button above fold; pricing honestly marks Pro as coming-soon waitlist; no fake social proof.
