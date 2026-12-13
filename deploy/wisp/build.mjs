// Build the wisp.techinpeace.com site from the WISP page on the main site.
// landing/wisp.html stays the single source. This copies it as index.html,
// points the shared nav and footer at www.techinpeace.com, and copies only the
// files the page loads.
//
//   node deploy/wisp/build.mjs [outDir]          default outDir: dist/wisp
//   GUMROAD_URL=https://... node deploy/wisp/build.mjs
//
// Without GUMROAD_URL the template download section is left out, so the
// public page never shows the "Gumroad link needed" placeholder.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = path.resolve(process.argv[2] || path.join(ROOT, 'dist', 'wisp'));
const MAIN = 'https://www.techinpeace.com';
const SITE = 'https://wisp.techinpeace.com';
const GUMROAD_URL = process.env.GUMROAD_URL || '';

export function buildPage(src, { gumroadUrl = '' } = {}) {
  let s = src;
  const swap = (from, to) => {
    if (!s.includes(from)) throw new Error(`Expected text not found: ${from}`);
    s = s.split(from).join(to);
  };
  swap('<link rel="canonical" href="https://www.techinpeace.com/wisp">', `<link rel="canonical" href="${SITE}/">`);
  swap('<meta property="og:url" content="https://www.techinpeace.com/wisp">', `<meta property="og:url" content="${SITE}/">`);
  // The WISP page itself is this site's home.
  s = s.replace(/href="\/wisp"/g, 'href="/"');
  // The footer's Home link goes back to the main site.
  swap('<a href="/">Home</a>', `<a href="${MAIN}/">Tech in Peace home</a>`);
  // Other site pages live on the main site. Files the page loads stay local.
  s = s.replace(/href="\/(scan|mac-support|workshops|about|privacy)((?:#[^"]*)?)"/g, `href="${MAIN}/$1$2"`);
  s = s.split('href="/#pricing"').join(`href="${MAIN}/#pricing"`);
  // Template download: real link, or drop the section.
  const start = s.indexOf('  <section class="block alt" id="template">');
  if (start === -1) throw new Error('Template section not found');
  const end = s.indexOf('</section>', start) + '</section>\n'.length;
  if (gumroadUrl) {
    if (!/^https:\/\/[a-z0-9.-]*gumroad\.com\//.test(gumroadUrl)) throw new Error('GUMROAD_URL must be an https gumroad.com link');
    let sec = s.slice(start, end)
      .replace('href="#gumroad-link-needed"', `href="${gumroadUrl}"`)
      .replace(/\s*<!-- PLACEHOLDER:[^>]*-->/, '')
      .replace(/\s*<span class="placeholder-note">[^<]*<\/span>/, '');
    s = s.slice(0, start) + sec + s.slice(end);
  } else {
    s = s.slice(0, start) + s.slice(end + 1);
  }
  return s;
}

const COPY = [
  ['public/wisp-quiz.js', 'wisp-quiz.js'],
  ['public/wisp-quiz.css', 'wisp-quiz.css'],
  ['landing/logo-dark-bg.svg', 'logo-dark-bg.svg'],
  ['landing/logo-mark.png', 'logo-mark.png'],
  ['landing/logo-gold.png', 'logo-gold.png'],
  ['landing/key-outline.png', 'key-outline.png'],
];

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  fs.rmSync(OUT, { recursive: true, force: true });
  fs.mkdirSync(OUT, { recursive: true });
  const page = buildPage(fs.readFileSync(path.join(ROOT, 'landing/wisp.html'), 'utf8'), { gumroadUrl: GUMROAD_URL });
  fs.writeFileSync(path.join(OUT, 'index.html'), page);
  for (const [from, to] of COPY) fs.copyFileSync(path.join(ROOT, from), path.join(OUT, to));
  fs.writeFileSync(path.join(OUT, 'robots.txt'), 'User-agent: *\nAllow: /\n');
  // Fail the build if the page points at a local file that was not copied.
  for (const m of page.matchAll(/(?:src|href)="\/([^"#?]+)"/g)) {
    if (!fs.existsSync(path.join(OUT, m[1]))) throw new Error(`Page needs /${m[1]} but it was not copied`);
  }
  console.log(`Built ${OUT}${GUMROAD_URL ? '' : ' (template section left out: no GUMROAD_URL)'}`);
}
