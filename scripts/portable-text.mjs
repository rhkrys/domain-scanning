// Turns a Sanity post body (Portable Text) into HTML. Everything is escaped,
// and links are limited to safe kinds.

export const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

export function safeUrl(href) {
  const h = String(href ?? '').trim();
  if (/^(https?:\/\/|mailto:|tel:)/i.test(h) || /^#/.test(h) || /^\/(?![/\\])/.test(h)) return h;
  throw new Error(`Link not allowed: ${h}`);
}

export const slugify = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
export const plain = (b) => (b.children || []).map((c) => c.text).join('');

function inline(block) {
  const defs = Object.fromEntries((block.markDefs || []).map((d) => [d._key, d]));
  return (block.children || []).map((span) => {
    let out = esc(span.text);
    for (const m of span.marks || []) {
      if (m === 'strong') out = `<b>${out}</b>`;
      else if (m === 'em') out = `<em>${out}</em>`;
      else if (m === 'code') out = `<code>${out}</code>`;
      else if (defs[m]?._type === 'link') out = `<a href="${esc(safeUrl(defs[m].href))}">${out}</a>`;
      else throw new Error(`Unknown mark: ${m}`);
    }
    return out;
  }).join('');
}

const blank = (url) => (/^https:\/\/calendly\.com\//.test(url) ? ' target="_blank" rel="noopener"' : '');

const custom = {
  dataTable: ({ rows }) => {
    const [head, ...body] = rows.map((r) => r.cells);
    return `<div class="table"><table>\n<thead><tr>${head.map((c) => `<th scope="col">${esc(c)}</th>`).join('')}</tr></thead>\n<tbody>\n${body.map((r) => `<tr><th scope="row">${esc(r[0])}</th>${r.slice(1).map((c) => `<td>${esc(c)}</td>`).join('')}</tr>`).join('\n')}\n</tbody></table></div>`;
  },
  faqList: ({ items }) => items.map((i) => `<details><summary>${esc(i.question)}</summary><div class="answer"><p>${esc(i.answer)}</p></div></details>`).join('\n'),
  callToAction: ({ heading, text, buttonLabel, buttonUrl }) => `<div class="cta">\n${heading ? `<h2>${esc(heading)}</h2>\n` : ''}${(text || []).map((b) => `<p>${inline(b)}</p>`).join('\n')}\n<a class="btn btn-gold" href="${esc(safeUrl(buttonUrl))}"${blank(buttonUrl)}>${esc(buttonLabel)}</a>\n</div>`,
};

export function toHtml(blocks) {
  const out = [];
  let list = null;
  const close = () => { if (list) { out.push(`</${list}>`); list = null; } };
  for (const b of blocks) {
    if (b._type !== 'block') {
      close();
      if (!custom[b._type]) throw new Error(`Unknown block: ${b._type}`);
      out.push(custom[b._type](b));
      continue;
    }
    if (b.listItem) {
      const tag = b.listItem === 'number' ? 'ol' : 'ul';
      if (list !== tag) { close(); out.push(`<${tag}>`); list = tag; }
      out.push(`<li>${inline(b)}</li>`);
      continue;
    }
    close();
    if (b.style === 'h2' || b.style === 'h3') out.push(`<${b.style} id="${slugify(plain(b))}">${inline(b)}</${b.style}>`);
    else out.push(`<p>${inline(b)}</p>`);
  }
  close();
  return out.join('\n');
}
