/* global clients */
self.addEventListener("push", (event) => {
  let payload = {
    title: "OMNI-GUARD Security Alert",
    body: "A new security event requires your attention.",
    url: "/threats",
    severity: "HIGH",
  };
  if (event.data) {
    try {
      payload = { ...payload, ...event.data.json() };
    } catch {
      payload.body = event.data.text();
    }
  }

  event.waitUntil(
    self.registration.showNotification(payload.title, {
      body: payload.body,
      icon: "/omni-logo.png",
      badge: "/omni-logo.png",
      tag: payload.tag || "omni-guard-alert",
      data: { url: payload.url || "/threats" },
      requireInteraction: payload.severity === "CRITICAL",
    })
  );
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const targetUrl = (event.notification.data && event.notification.data.url) || "/threats";
  event.waitUntil(
    clients.matchAll({ type: "window", includeUncontrolled: true }).then((clientList) => {
      for (const client of clientList) {
        if (client.url.includes(targetUrl) && "focus" in client) {
          return client.focus();
        }
      }
      if (clients.openWindow) {
        return clients.openWindow(targetUrl);
      }
    })
  );
});
