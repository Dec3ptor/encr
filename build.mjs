import { build } from 'esbuild';
import { readFile, writeFile } from 'node:fs/promises';
import { createHash } from 'node:crypto';

const font = async (p) => 'data:font/woff2;base64,' + (await readFile(`node_modules/${p}`)).toString('base64');
const sha = (s) => `'sha256-${createHash('sha256').update(s).digest('base64')}'`;

const js = (await build({
  entryPoints: ['src/app.js'], bundle: true, minify: true, format: 'iife', target: 'es2022', write: false,
})).outputFiles[0].text.replaceAll('</script', '<\\/script');
const css = (await readFile('src/style.css', 'utf8'))
  .replace('SANS', await font('@fontsource-variable/hanken-grotesk/files/hanken-grotesk-latin-wght-normal.woff2'))
  .replace('MONO', await font('@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2'));

// connect-src and form-action are blocked, so scripts here cannot make network requests.
const csp = `default-src 'none'; script-src ${sha(js)} 'wasm-unsafe-eval'; style-src ${sha(css)}; font-src data:; img-src data:; base-uri 'none'; form-action 'none'`;
const html = (await readFile('src/index.html', 'utf8'))
  .replace('__CSP__', () => csp).replace('__CSS__', () => css).replace('__JS__', () => js);
await writeFile('index.html', html);
console.log(`index.html ${(html.length / 1024).toFixed(0)} KB`);
