// Saves every published Sanity post to content/blog/. Read-only: it never
// changes anything in Sanity. Review the diff, then build.
//
// Usage: npm run content:pull
// The project and dataset come from content/site.json. They are not secrets.
// SANITY_PROJECT_ID and SANITY_DATASET override them.

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const site = JSON.parse(fs.readFileSync(path.join(root, 'content/site.json'), 'utf8'));
const id = process.env.SANITY_PROJECT_ID || site.sanityProjectId;
const dataset = process.env.SANITY_DATASET || site.sanityDataset;
if (!/^[a-z0-9]+$/.test(id || '')) throw new Error('Set sanityProjectId in content/site.json.');
if (!/^[a-z0-9_-]+$/.test(dataset || '')) throw new Error('Bad SANITY_DATASET.');

const query = '*[_type == "post" && defined(slug.current) && publishedAt <= now()]{_type,title,slug,metaDescription,excerpt,publishedAt,updatedAt,author,shortAnswer,body}';
const res = await fetch(`https://${id}.api.sanity.io/v2025-02-19/data/query/${dataset}?perspective=published&query=${encodeURIComponent(query)}`);
if (!res.ok) throw new Error(`Sanity answered ${res.status}`);
const { result } = await res.json();
if (!result.length) throw new Error('Sanity returned no published posts. Nothing was changed.');

const dir = path.join(root, 'content/blog');
for (const p of result) {
  if (!/^[a-z0-9-]+$/.test(p.slug.current)) throw new Error(`Bad web address for: ${p.title}`);
  fs.writeFileSync(path.join(dir, `${p.slug.current}.json`), `${JSON.stringify(p, null, 2)}\n`);
}
console.log(`Saved ${result.length} post(s). Posts removed in Sanity are not deleted here.`);
