# diljot.co.uk

Personal site and blog, built with [Astro](https://astro.build) and deployed to GitHub Pages.

## Develop

```sh
npm install
npm run dev       # http://localhost:4321
npm run build     # static output in dist/
npm run preview   # serve the built site
```

Requires Node 22 or later.

## Writing

Posts are MDX files in `src/content/posts/`. Frontmatter fields are defined in `src/content.config.ts`
(`title`, `description`, `date`, `kicker`, `lead`, `theme`, and so on). A post is served at `/posts/<file name>/`.
Set `draft: true` to hide one.

Site name, nav labels and links live in `src/site.ts`.

## Layout

- `src/pages/`: routes (home, about, blog list, post template, RSS)
- `src/components/`: header, post list, and the figure and callout pieces used inside posts
- `src/content/posts/`: the posts
- `src/vendor/insaniyat/`: a snapshot of the Insaniyat library used by the inline toy example
- `public/`: static files, including `CNAME` for the custom domain

## Deploy

Pushing to `main` runs `.github/workflows/deploy.yml`, which builds the site and publishes it to GitHub Pages.
In the repository settings, set Pages to deploy from **GitHub Actions**.
