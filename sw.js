// sw.js — Service Worker de PulseFlow Enterprise (v14)
// Permite notificaciones nativas enriquecidas con botones en Chrome/Edge/Android
// y enfocar/abrir el chat exacto al hacer clic desde YouTube u otra app.
// NO intercepta fetch() para que /api/wa-bridge y /api/webhook nunca usen caché obsoleta.

self.addEventListener('install', (event) => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
  const data = event && event.data;
  if (!data || typeof data !== 'object') return;
  if (data.type === 'PF_SW_SHOW_NOTIF' && data.title) {
    event.waitUntil(
      self.registration.showNotification(data.title, data.options || {})
    );
  }
});

self.addEventListener('notificationclick', (event) => {
  const notif = event.notification;
  const action = event.action || 'open';
  const payload = (notif && notif.data) || {};
  notif.close();

  if (action === 'dismiss') return;

  const chatId = payload.chatId ? String(payload.chatId) : '';
  const isTest = Boolean(payload.isTest);
  const targetUrl = chatId && !isTest
    ? `./?pf_open_chat=${encodeURIComponent(chatId)}`
    : './';

  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((windowClients) => {
      for (const client of windowClients) {
        if ('focus' in client) {
          return client.focus().then(() => {
            client.postMessage({
              type: 'PF_SW_OPEN_CHAT',
              chatId,
              isTest
            });
          });
        }
      }
      if (self.clients.openWindow) {
        return self.clients.openWindow(targetUrl);
      }
    })
  );
});

// Preparado para Web Push (VAPID) si más adelante se agrega envío con pestaña cerrada
self.addEventListener('push', (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch (_) {
    payload = { body: event.data ? event.data.text() : 'Nuevo mensaje recibido' };
  }
  const title = payload.title || 'PulseFlow Enterprise · Nuevo mensaje';
  const options = {
    body: payload.body || 'Un cliente te escribió. Pulsa para abrir el chat.',
    icon: payload.icon || './pf-icon-192.png',
    badge: payload.badge || './pf-icon-192.png',
    tag: payload.tag || 'pf-push-msg',
    renotify: true,
    requireInteraction: true,
    vibrate: [120, 60, 180],
    actions: [
      { action: 'open', title: 'Abrir chat' },
      { action: 'dismiss', title: 'Cerrar' }
    ],
    data: { chatId: payload.chatId || '', isTest: false }
  };
  event.waitUntil(self.registration.showNotification(title, options));
});
