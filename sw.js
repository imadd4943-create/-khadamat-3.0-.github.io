'use strict';
const CACHE_NAME = 'khadamat-pi-v119-test';
const APP_SHELL = './';
const ASSETS = [
  './',
  './3d-print-pla-439e182bd8.jpg',
  './b2b-contract-42767ba89b.jpg',
  './business-5ff6b8374d.jpg',
  './business.html',
  './cnc-cut-engrave-49cd28ee71.jpg',
  './commercial-print-8e1d63c629.jpg',
  './daily-8cac80e1f6.jpg',
  './daily.html',
  './heat-press-c82179062d.jpg',
  './icon-192.png',
  './icon-512.png',
  './img-01-69872d83c7.webp',
  './img-02-fb4f3d71ec.webp',
  './img-16-3c25ea77ef.webp',
  './img-17-4b9ec4ba23.webp',
  './img-18-234b822e55.webp',
  './img-19-c6c0d268c9.webp',
  './index.html',
  './interior-e53937d52e.jpg',
  './interior.html',
  './laser-engrave-443fd353d3.jpg',
  './manifest.json',
  './terms-of-service.html',
  './privacy-policy.html',
  './proofpass-dami13solo.webp',
  './pi-wallet-qr.webp',
  './print-copy-bind-498a4582fc.jpg',
  './robots.txt',
  './sitemap.xml',
  './students-ef852cba6b.jpg',
  './students.html',
  './work-3af5b4546d.jpg',
  './work.html',
  './workshop-4e65144024.jpg',
  './workshop.html'
];

self.addEventListener('install', (event) => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_NAME);
    // Cache each resource independently so one missing optional file cannot abort the whole install.
    await Promise.all(ASSETS.map(async (asset) => {
      try {
        const response = await fetch(asset, { cache: 'reload' });
        if (response.ok && response.type === 'basic') await cache.put(asset, response);
      } catch (_) { /* Keep installing; online use remains available. */ }
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter((key) => key.startsWith('khadamat-national-') && key !== CACHE_NAME)
      .map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});

const __PI_BYPASS__ = ['validation-key.txt','pi-app-validation.txt'];
self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  // Never persist query-bearing URLs (e.g. order tracking) in the app-shell cache.
  if (url.search || request.headers.has('Authorization')) return;

  if (request.mode === 'navigate') {
    event.respondWith((async () => {
      try {
        const response = await fetch(request);
        if (response && response.ok) {
          const cache = await caches.open(CACHE_NAME);
          await cache.put(APP_SHELL, response.clone());
        }
        return response;
      } catch (_) {
        return (await caches.match(APP_SHELL)) || Response.error();
      }
    })());
    return;
  }

  // Cache-first only for same-origin static assets; refresh cache in the background on misses.
  event.respondWith((async () => {
    const cached = await caches.match(request);
    if (cached) return cached;
    try {
      const response = await fetch(request);
      if (response && response.ok && response.type === 'basic') {
        const cache = await caches.open(CACHE_NAME);
        await cache.put(request, response.clone());
      }
      return response;
    } catch (_) {
      return Response.error();
    }
  })());
});
