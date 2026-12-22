// Builds /blog, /quiz, sitemap.xml and robots.txt into build/.
// Posts come from content/blog/*.json. Run `npm run content:pull` first to
// bring in the latest published posts from Sanity.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { esc, toHtml } from './portable-text.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SITE = 'https://www.techinpeace.com';
const read = (p) => fs.readFileSync(path.join(ROOT, p), 'utf8');
const json = (o) => `<script type="application/ld+json">\n${JSON.stringify(o, null, 1).replace(/</g, '\\u003c')}\n</script>`;
const longDate = (d) => new Date(`${d.slice(0, 10)}T12:00:00Z`).toLocaleDateString('en-US', { year: 'numeric', month: 'long', day: 'numeric', timeZone: 'UTC' });

export function loadPosts(dir = path.join(ROOT, 'content/blog')) {
  const posts = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8')));
  for (const p of posts) {
    for (const k of ['title', 'metaDescription', 'excerpt', 'publishedAt', 'author', 'shortAnswer', 'body']) if (!p[k]) throw new Error(`Post is missing ${k}: ${p.title}`);
    if (!/^[a-z0-9-]+$/.test(p.slug?.current || '')) throw new Error(`Bad web address for: ${p.title}`);
  }
  return posts.sort((a, b) => b.publishedAt.localeCompare(a.publishedAt));
}

function page(v) {
  const vars = { ogType: 'website', schema: '', quizCurrent: '', blogCurrent: '', ...v, css: read('templates/page.css') };
  vars.title = esc(v.title);
  vars.description = esc(v.description);
  return read('templates/layout.html').replace(/\{\{(\w+)\}\}/g, (_, k) => {
    if (vars[k] === undefined) throw new Error(`Layout value missing: ${k}`);
    return vars[k];
  });
}

export function renderPost(p) {
  const url = `${SITE}/blog/${p.slug.current}`;
  const faqs = p.body.filter((b) => b._type === 'faqList').flatMap((b) => b.items);
  const updated = p.updatedAt || p.publishedAt;
  const graph = [{
    '@type': 'BlogPosting', headline: p.title, description: p.metaDescription, mainEntityOfPage: url, image: `${SITE}/logo-gold.png`,
    datePublished: p.publishedAt.slice(0, 10), dateModified: updated.slice(0, 10),
    author: { '@type': 'Person', name: p.author },
    publisher: { '@type': 'Organization', name: 'Tech in Peace by CPI', url: `${SITE}/`, logo: { '@type': 'ImageObject', url: `${SITE}/logo-gold.png` } },
  }];
  if (faqs.length) graph.push({ '@type': 'FAQPage', mainEntity: faqs.map((f) => ({ '@type': 'Question', name: f.question, acceptedAnswer: { '@type': 'Answer', text: f.answer } })) });
  return page({
    title: p.title, description: p.metaDescription, url, ogType: 'article', blogCurrent: ' aria-current="true"',
    schema: json({ '@context': 'https://schema.org', '@graph': graph }),
    body: `<div class="hero"><div class="read">
 <p class="crumb"><a href="/blog">Blog</a></p>
 <h1>${esc(p.title)}</h1>
 <p>${esc(p.excerpt)}</p>
 <p class="by">By ${esc(p.author)}, Tech in Peace. Updated <time datetime="${updated.slice(0, 10)}">${longDate(updated)}</time>.</p>
</div></div>
<div class="band"><div class="read">
${toHtml(p.shortAnswer)}
</div></div>
<main class="read">
${toHtml(p.body)}
</main>`,
  });
}

export function renderIndex(posts) {
  return page({
    title: 'Blog: Plain-Language Tech Help | Tech in Peace', url: `${SITE}/blog`, blogCurrent: ' aria-current="page"',
    description: 'Plain-language answers to the tech questions small business and website owners ask. Short guides, clear steps and no jargon.',
    body: `<div class="hero"><div class="read">
 <h1>Tech help <em>in plain language</em></h1>
 <p>Short guides for people who run a business, not an IT department.</p>
</div></div>
<main class="read">
<div class="cards">
${posts.map((p) => `<article class="card"><p class="date">${longDate(p.publishedAt)}</p><h2><a href="/blog/${p.slug.current}">${esc(p.title)}</a></h2><p>${esc(p.excerpt)}</p></article>`).join('\n')}
</div>
</main>`,
  });
}

export function renderQuiz(quiz, tallyFormId) {
  if (tallyFormId && !/^[A-Za-z0-9]+$/.test(tallyFormId)) throw new Error('Bad Tally form ID');
  const body = tallyFormId
    ? `<iframe class="quiz-frame" data-tally-src="https://tally.so/embed/${tallyFormId}?hideTitle=1&amp;transparentBackground=1&amp;dynamicHeight=1" title="${esc(quiz.title)}" loading="lazy"></iframe>
<noscript><p><a href="https://tally.so/r/${tallyFormId}">Take the quiz on Tally</a></p></noscript>
<p>You see your result right away. Sharing your email is optional. The quiz runs on Tally. See our <a href="/privacy#privacy">privacy policy</a>.</p>
<script src="https://tally.so/widgets/embed.js" async></script>`
    : '<div class="note" data-quiz-pending><p><b>The quiz opens soon.</b> Until then, the <a href="/scan">free website scan</a> checks the technical side in about a minute.</p></div>';
  return page({
    title: 'Website Owner Quiz: How Ready Is Your Website?', url: `${SITE}/quiz`, quizCurrent: ' aria-current="page"',
    description: 'A free 3-minute quiz for website owners. Ten plain questions about logins, backups, updates and email, with a clear next step at the end.',
    body: `<div class="hero"><div class="read">
 <h1>How ready <em>is your website?</em></h1>
 <p>${esc(quiz.intro)}</p>
</div></div>
<main class="read">
<h2>Take the quiz</h2>
${body}
</main>`,
  });
}

const PAGES = ['/', '/scan', '/mac-support', '/workshops', '/about', '/wisp', '/quiz', '/blog', '/privacy'];
export function renderSitemap(posts) {
  const urls = [...PAGES.map((p) => [p, null]), ...posts.map((p) => [`/blog/${p.slug.current}`, (p.updatedAt || p.publishedAt).slice(0, 10)])];
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.map(([u, d]) => `<url><loc>${SITE}${u}</loc>${d ? `<lastmod>${d}</lastmod>` : ''}</url>`).join('\n')}\n</urlset>\n`;
}

export function build(out = path.join(ROOT, 'build')) {
  const posts = loadPosts();
  const { tallyFormId } = JSON.parse(read('content/site.json'));
  fs.rmSync(out, { recursive: true, force: true });
  fs.mkdirSync(path.join(out, 'blog'), { recursive: true });
  const put = (f, s) => fs.writeFileSync(path.join(out, f), s);
  put('blog/index.html', renderIndex(posts));
  for (const p of posts) put(`blog/${p.slug.current}.html`, renderPost(p));
  put('quiz.html', renderQuiz(JSON.parse(read('content/quiz/website-owner.json')), tallyFormId));
  put('sitemap.xml', renderSitemap(posts));
  put('robots.txt', `User-agent: *\nAllow: /\n\nSitemap: ${SITE}/sitemap.xml\n`);
  return posts.length;
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) console.log(`Built ${build()} post(s), the quiz page and the sitemap.`);
