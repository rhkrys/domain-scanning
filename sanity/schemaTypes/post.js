// The blog post form in Sanity. The dataset is public on the free plan, so
// never put client details or private notes in a post.

const need = (r) => r.required();
const richText = { type: 'block', styles: [{ title: 'Normal', value: 'normal' }, { title: 'Heading', value: 'h2' }, { title: 'Small heading', value: 'h3' }], lists: [{ title: 'Bullets', value: 'bullet' }, { title: 'Numbers', value: 'number' }] };
const simpleText = { type: 'block', styles: [{ title: 'Normal', value: 'normal' }], lists: [] };

export const dataTable = {
  name: 'dataTable', title: 'Table', type: 'object',
  fields: [{ name: 'rows', title: 'Rows (first row is the heading)', type: 'array', validation: need, of: [{ type: 'object', name: 'row', fields: [{ name: 'cells', type: 'array', of: [{ type: 'string' }] }] }] }],
};
export const faqList = {
  name: 'faqList', title: 'Questions and answers', type: 'object',
  fields: [{ name: 'items', title: 'Questions', type: 'array', validation: need, of: [{ type: 'object', name: 'faq', fields: [{ name: 'question', type: 'string', validation: need }, { name: 'answer', type: 'text', rows: 3, validation: need }] }] }],
};
export const callToAction = {
  name: 'callToAction', title: 'Call to action box', type: 'object',
  fields: [
    { name: 'heading', type: 'string' },
    { name: 'text', type: 'array', of: [simpleText] },
    { name: 'buttonLabel', type: 'string', validation: need },
    { name: 'buttonUrl', type: 'url', validation: (r) => r.required().uri({ allowRelative: true, scheme: ['https'] }) },
  ],
};
export const post = {
  name: 'post', title: 'Blog post', type: 'document',
  fields: [
    { name: 'title', type: 'string', description: 'Also the title in Google. Aim for 60 characters or fewer.', validation: need },
    { name: 'slug', title: 'Web address', type: 'slug', options: { source: 'title' }, validation: need },
    { name: 'metaDescription', title: 'Google description', type: 'text', rows: 2, description: 'Aim for 155 characters or fewer.', validation: need },
    { name: 'excerpt', title: 'One-line intro', type: 'text', rows: 2, validation: need },
    { name: 'publishedAt', title: 'Publish date', type: 'datetime', validation: need },
    { name: 'updatedAt', title: 'Last updated', type: 'datetime' },
    { name: 'author', type: 'string', initialValue: 'Crystal Pugh', validation: need },
    { name: 'shortAnswer', title: 'Short answer (cream band)', type: 'array', of: [simpleText], validation: need },
    { name: 'body', type: 'array', of: [richText, { type: 'dataTable' }, { type: 'faqList' }, { type: 'callToAction' }], validation: need },
  ],
};
