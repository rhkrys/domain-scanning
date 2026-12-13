// The wisp.techinpeace.com build: one page made from landing/wisp.html.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildPage } from '../deploy/wisp/build.mjs';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const SRC = fs.readFileSync(path.join(ROOT, 'landing/wisp.html'), 'utf8');

test('the WISP site points other pages at the main site and keeps its files local', () => {
  const page = buildPage(SRC);
  assert.ok(page.includes('<link rel="canonical" href="https://wisp.techinpeace.com/">'));
  assert.ok(page.includes('href="https://www.techinpeace.com/privacy#privacy"'), 'quiz form keeps its privacy link');
  assert.ok(!/href="\/(scan|mac-support|workshops|about|privacy|wisp|#pricing)["#]/.test(page), 'no relative links to main-site pages');
  assert.ok(page.includes('<script src="/wisp-quiz.js" defer></script>'));
  assert.ok(page.includes('<form class="quiz" id="quiz-form"'));
});

test('without a Gumroad link the template placeholder never ships', () => {
  const page = buildPage(SRC);
  assert.ok(!page.includes('gumroad-link-needed'));
  assert.ok(!page.includes('id="template"'));
});

test('with a Gumroad link the download button uses it', () => {
  const page = buildPage(SRC, { gumroadUrl: 'https://example.gumroad.com/l/wisp' });
  assert.ok(page.includes('href="https://example.gumroad.com/l/wisp" data-gumroad="wisp-template"'));
  assert.ok(!page.includes('Placeholder: Gumroad link needed'));
  assert.throws(() => buildPage(SRC, { gumroadUrl: 'https://evil.example.com/x' }));
});
