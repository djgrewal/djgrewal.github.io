import { defineCollection } from 'astro:content';
import { glob } from 'astro/loaders';
import { z } from 'astro/zod';

const posts = defineCollection({
  loader: glob({ pattern: '**/*.{md,mdx}', base: './src/content/posts' }),
  schema: z.object({
    title: z.string(),
    description: z.string(),
    date: z.coerce.date(),
    topics: z.array(z.string()).default([]),
    kicker: z.string().optional(),       // e.g. "Proposal"
    lead: z.string().optional(),         // italic line under the title
    theme: z.enum(['light', 'blue']).default('light'),
    headerLabel: z.string().optional(),  // shown after "diljot |" in the header
    cover: z.string().optional(),        // wide image shown under the title
    coverAlt: z.string().optional(),
    draft: z.boolean().default(false),
  }),
});

export const collections = { posts };
