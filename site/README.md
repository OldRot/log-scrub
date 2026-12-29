# log-scrub site

Static marketing site for log-scrub. Pure HTML/CSS/vanilla JS, no build step, no external assets.

## Preview

Open `index.html` in any browser, or serve the folder:

```sh
python -m http.server 8080
# then visit http://localhost:8080
```

## Deploy

Any static host works (GitHub Pages, Netlify, Vercel, S3). Upload the contents of `site/`. No server-side code required.

## Files

- `index.html` — page content
- `styles.css` — styles
- `app.js` — interactions (copy, tabs, nav, terminal demo, reveal, waitlist)
- `DESIGN.md` — aesthetic and layout rationale
