// The blog, quiz page and sitemap build, and the staging rules that serve them.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { loadPosts, renderIndex, renderPost, renderQuiz, renderSitemap } from '../scripts/build-site.mjs';
import { safeUrl, toHtml } from '../scripts/portable-text.mjs';

const read = (p) => fs.readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const posts = loadPosts();
const quiz = JSON.parse(read('content/quiz/website-owner.json'));
const bodyText = (h) => h.slice(h.indexOf('<body>')).replace(/<script[\s\S]*?<\/script>/g, '').replace(/<[^>]+>/g, ' ');

test('every post builds with one h1, valid schema and working in-page links', () => {
  for (const p of posts) {
    const h = renderPost(p);
    assert.equal(h.match(/<h1/g).length, 1);
    assert.ok(!h.includes('{{'));
    JSON.parse(h.match(/ld\+json">([\s\S]*?)<\/script>/)[1]);
    for (const [, id] of h.matchAll(/href="#([^"]+)"/g)) assert.ok(h.includes(`id="${id}"`), `no heading for #${id}`);
    assert.ok(p.title.length <= 60 && p.metaDescription.length <= 160);
  }
});

test('pages follow the copy rules', () => {
  for (const h of [...posts.map(renderPost), renderIndex(posts), renderQuiz(quiz, 'abc123')]) {
    assert.ok(!h.includes('—'), 'no em dashes');
    assert.ok(!/cybersecurity/i.test(bodyText(h)));
    assert.ok(!bodyText(h).includes('$29'), 'the website owner price is $19');
  }
});

test('text is escaped and unsafe links are refused', () => {
  const b = { _type: 'block', style: 'normal', markDefs: [], children: [{ text: '<script>x</script>', marks: [] }] };
  assert.equal(toHtml([b]), '<p>&lt;script&gt;x&lt;/script&gt;</p>');
  for (const u of ['javascript:alert(1)', '//evil.example', '/\\evil.example', 'data:text/html,x']) assert.throws(() => safeUrl(u));
});

test('the quiz scores to 100 and every score has exactly one result', () => {
  assert.equal(quiz.questions.length * Math.max(...quiz.answers.map((a) => a.points)), 100);
  for (let s = 0; s <= 100; s += 5) assert.equal(quiz.results.filter((r) => s >= r.min && s <= r.max).length, 1, `score ${s}`);
  assert.equal(quiz.contact.optional, true);
  assert.equal(quiz.contact.newsletterChecked, false);
});

test('the quiz page shows Tally only when a form ID is set, and links to privacy', () => {
  assert.ok(renderQuiz(quiz, '').includes('data-quiz-pending'));
  const live = renderQuiz(quiz, 'abc123');
  assert.ok(live.includes('https://tally.so/embed/abc123') && live.includes('/privacy#privacy'));
  assert.throws(() => renderQuiz(quiz, '"><script>'));
});

test('the sitemap lists the blog, quiz and every post', () => {
  const s = renderSitemap(posts);
  for (const u of ['/blog', '/quiz', ...posts.map((p) => `/blog/${p.slug.current}`)]) assert.ok(s.includes(`https://www.techinpeace.com${u}</loc>`));
});

test('staging routes the new pages and allows Tally', () => {
  const t = read('deploy/aws-static/template-staging.yaml');
  const code = t.slice(t.indexOf('var PAGES'), t.indexOf('# Same security headers'));
  const handler = new Function(`${code}; return handler;`)();
  const go = (uri) => handler({ request: { uri } }).uri;
  assert.equal(go('/blog'), '/blog/index.html');
  assert.equal(go('/blog/'), '/blog/index.html');
  assert.equal(go('/blog/sftp-vs-ftp'), '/blog/sftp-vs-ftp.html');
  assert.equal(go('/quiz'), '/quiz.html');
  assert.equal(go('/app.js'), '/app.js');
  assert.match(t, /script-src [^;]*https:\/\/tally\.so/);
  assert.match(t, /frame-src [^;]*https:\/\/tally\.so/);
});

test('WISP stays on wisp.techinpeace.com and out of staging', () => {
  assert.doesNotMatch(read('deploy/aws-static/template-staging.yaml'), /wisp\.html|wisp-quiz/);
  assert.match(read('deploy/staging.sh'), /landing\/wisp\*\) continue/);
  assert.doesNotMatch(read('deploy/staging.sh'), /put public\/wisp/);
  const pages = fs.readdirSync(new URL('../landing', import.meta.url)).filter((n) => n.endsWith('.html') && !n.startsWith('wisp')).map((n) => `landing/${n}`);
  for (const f of [...pages, 'public/index.html', 'templates/layout.html']) assert.doesNotMatch(read(f), /href="\/wisp/, f);
});

test('pages load scripts only from our site, Calendly or Tally', () => {
  for (const f of fs.readdirSync(new URL('../landing', import.meta.url)).filter((n) => n.endsWith('.html') && !n.startsWith('wisp'))) {
    for (const [, src] of read(`landing/${f}`).matchAll(/<script[^>]*\ssrc="([^"]+)"/g)) assert.match(src, /^(\/(?!\/)|https:\/\/assets\.calendly\.com\/)/, `${f}: ${src}`);
  }
});
