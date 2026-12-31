export const SITE = {
  name: 'diljot',
  postsLabel: 'Blog',     // nav label and page title for the blog section
  email: 'diljot@live.co.uk',
  github: 'https://github.com/djgrewal',
  linkedin: 'https://www.linkedin.com/in/diljot/',
};
export const NAV = [
  { label: 'Home', href: '/' },
  { label: SITE.postsLabel, href: '/posts/' },
  { label: 'About', href: '/about/' },
];
export const fmtDate = (d: Date) =>
  `${d.getUTCFullYear()}.${String(d.getUTCMonth() + 1).padStart(2, '0')}.${String(d.getUTCDate()).padStart(2, '0')}`;
