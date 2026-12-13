import fs from 'node:fs';

// A lightweight contour pattern that scales with both page headers.
const contours = Array.from({length:32}, (_,i)=>
  `<path d="M0 ${90+i*3} C150 ${185-i*4} 184 ${-85+i*8} 322 ${50+i*3} S500 ${127-i*7} 650 ${-60+i*6}"/>`
).join('');
const art = `<svg class="contours" aria-hidden="true" viewBox="0 0 640 160" preserveAspectRatio="none" fill="none">
  <defs><linearGradient id="wave"><stop stop-color="#67baff" stop-opacity="0"/><stop offset=".49" stop-color="#59bfff" stop-opacity=".45"/><stop offset="1" stop-color="#71f2ce" stop-opacity=".9"/></linearGradient></defs>
  <g stroke="url(#wave)" stroke-width="1">${contours}</g>
</svg>`;

export function page(name) {
  return fs.readFileSync(new URL(name,import.meta.url),'utf8')
    .replace('<!--ART-->',art)
    .replace('/*THEME*/',()=>fs.readFileSync(new URL('theme.css',import.meta.url),'utf8'));
}
