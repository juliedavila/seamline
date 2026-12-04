// The docs site. Its pages are the Markdown files in ../docs, unchanged, so
// the docs read the same on GitHub and here.
// Build: bun install --frozen-lockfile && bun run build
import { defineConfig } from 'vitepress'
import { fileURLToPath } from 'node:url'

// The pages live outside this folder, so Vue is resolved from here.
const dep = (p: string) => fileURLToPath(new URL('../node_modules/' + p, import.meta.url))
const repo = 'https://github.com/juliedavila/seamline'

export default defineConfig({
  title: 'Seamline',
  description: 'A small harness for running dynamic application security tests at release time.',
  lang: 'en-US',
  srcDir: '../docs',
  srcExclude: ['demo/**', 'diagrams/**'],
  outDir: './dist',
  cacheDir: './.vitepress/cache',
  base: '/seamline/',
  cleanUrls: true,
  lastUpdated: true,
  head: [['link', { rel: 'icon', type: 'image/svg+xml', href: '/seamline/seamline-mark.svg' }]],
  themeConfig: {
    logo: '/seamline-mark.svg',
    search: { provider: 'local' },
    outline: [2, 3],
    nav: [
      { text: 'See it run', link: '/demo' },
      { text: 'Deploy', link: '/deploying' },
      { text: 'Changelog', link: repo + '/blob/main/CHANGELOG.md' },
    ],
    sidebar: [
      {
        text: 'Start here',
        items: [
          { text: 'What Seamline is', link: '/' },
          { text: 'See it run', link: '/demo' },
          { text: 'The local stack', link: '/local-stack' },
          { text: 'Responsible use', link: '/responsible-use' },
        ],
      },
      {
        text: 'Adopt it',
        items: [
          { text: 'Deploy at your scale', link: '/deploying' },
          { text: 'The registry and pipelines', link: '/pipelines' },
          { text: 'For app teams', link: '/app-teams' },
          { text: 'Release gate', link: '/gate' },
          { text: 'Sinks: where results go', link: '/sinks' },
        ],
      },
      {
        text: 'How it is built',
        items: [
          { text: 'Design', link: '/design' },
          { text: 'Scope proxy', link: '/proxy' },
          { text: 'Identity broker', link: '/broker' },
          { text: 'Agent plugin', link: '/agent' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Interfaces and compatibility', link: '/interfaces' },
          { text: 'Threat model', link: '/threat-model' },
          { text: 'What the repository pulls', link: '/supply-chain' },
        ],
      },
    ],
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: { pattern: repo + '/edit/main/docs/:path', text: 'Edit this page on GitHub' },
    footer: { message: 'MIT licensed. An attack tool: use it only on systems you are authorized to test.' },
  },
  vite: {
    publicDir: fileURLToPath(new URL('../public', import.meta.url)),
    resolve: {
      alias: [
        { find: /^vue$/, replacement: dep('vue/dist/vue.runtime.esm-bundler.js') },
        { find: /^vue\/server-renderer$/, replacement: dep('vue/server-renderer/index.mjs') },
      ],
    },
  },
  markdown: {
    config(md) {
      // A link that leaves docs/ (the README, source files, the changelog)
      // has no page here, so it goes to the file on GitHub.
      md.core.ruler.push('repo-links', (state) => {
        for (const t of state.tokens)
          for (const c of t.children ?? []) {
            if (c.type !== 'link_open') continue
            const href = c.attrGet('href') ?? ''
            if (href.startsWith('../')) {
              c.attrSet('href', repo + '/blob/main/' + href.slice(3))
              c.attrSet('target', '_blank')
            } else if (/^(demo|diagrams)\//.test(href)) {
              c.attrSet('href', repo + '/tree/main/docs/' + href)
              c.attrSet('target', '_blank')
            }
          }
      })
    },
  },
})
