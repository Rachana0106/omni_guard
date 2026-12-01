import { createContext, useContext, useEffect, useRef, useState } from "react";
import { API_BASE, getAuthToken } from "../services/api";

const RealtimeContext = createContext({
  streamConnected: false,
  liveNotifications: [],
  notificationPermission: "default",
  requestBrowserNotifications: async () => "default",
  clearRealtimeState: () => {},
});

export function RealtimeProvider({ children }) {
  const [streamConnected, setStreamConnected] = useState(false);
  const [liveNotifications, setLiveNotifications] = useState([]);
  const [notificationPermission, setNotificationPermission] = useState(() =>
    typeof window !== "undefined" && "Notification" in window ? Notification.permission : "unsupported"
  );
  const esRef = useRef(null);
  const seenIdsRef = useRef(new Set());

  const showNativeBrowserNotification = async (payload) => {
    if (typeof window === "undefined" || !("Notification" in window)) return;
    if (Notification.permission !== "granted") return;

    const title = payload.title || "OMNI-GUARD Security Alert";
    const body = payload.message || "A security event was detected.";
    const tag = payload.id ? `omni-notif-${payload.id}` : `omni-notif-${Date.now()}`;

    try {
      if ("serviceWorker" in navigator) {
        const reg = await navigator.serviceWorker.getRegistration("/sw.js");
        if (reg && reg.showNotification) {
          await reg.showNotification(title, {
            body,
            icon: "/omni-logo.png",
            tag,
            data: { url: "/threats" },
          });
          return;
        }
      }
      new Notification(title, { body, icon: "/omni-logo.png", tag });
    } catch {
      // Ignore browser notification errors gracefully
    }
  };

  useEffect(() => {
    if (typeof window !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }

    const connectStream = async () => {
      if (esRef.current) {
        esRef.current.close();
        esRef.current = null;
      }

      const token = getAuthToken();
      const isLoggedIn = localStorage.getItem("omniLoggedIn") === "true";
      if (!token || !isLoggedIn) {
        setStreamConnected(false);
        setLiveNotifications([]);
        seenIdsRef.current.clear();
        return;
      }

      let streamUrl = "";
      try {
        const res = await fetch(`${API_BASE}/api/threats/stream-ticket`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok) {
          setStreamConnected(false);
          return;
        }
        const { ticket } = await res.json();
        streamUrl = `${API_BASE}/api/threats/stream?ticket=${encodeURIComponent(ticket)}`;
      } catch {
        setStreamConnected(false);
        return;
      }

      const es = new EventSource(streamUrl);
      esRef.current = es;

      es.onopen = () => setStreamConnected(true);
      es.onerror = () => setStreamConnected(false);

      es.addEventListener("notification", (evt) => {
        try {
          const data = JSON.parse(evt.data);
          if (data.id && seenIdsRef.current.has(data.id)) return;
          if (data.id) seenIdsRef.current.add(data.id);
          setLiveNotifications((prev) => [data, ...prev].slice(0, 30));
          showNativeBrowserNotification(data);
        } catch {
          // ignore malformed event
        }
      });
    };

    connectStream();
    window.addEventListener("omni-auth-changed", connectStream);
    window.addEventListener("storage", connectStream);

    return () => {
      window.removeEventListener("omni-auth-changed", connectStream);
      window.removeEventListener("storage", connectStream);
      if (esRef.current) {
        esRef.current.close();
        esRef.current = null;
      }
      setStreamConnected(false);
    };
  }, []);

  const requestBrowserNotifications = async () => {
    if (typeof window === "undefined" || !("Notification" in window)) return "unsupported";
    if (Notification.permission === "denied") {
      setNotificationPermission("denied");
      return "denied";
    }
    const perm = await Notification.requestPermission();
    setNotificationPermission(perm);
    if (perm === "granted" && "serviceWorker" in navigator) {
      await navigator.serviceWorker.register("/sw.js").catch(() => {});
    }
    return perm;
  };

  const clearRealtimeState = () => {
    if (esRef.current) {
      esRef.current.close();
      esRef.current = null;
    }
    setStreamConnected(false);
    setLiveNotifications([]);
    seenIdsRef.current.clear();
  };

  return (
    <RealtimeContext.Provider
      value={{
        streamConnected,
        liveNotifications,
        notificationPermission,
        requestBrowserNotifications,
        clearRealtimeState,
      }}
    >
      {children}
    </RealtimeContext.Provider>
  );
}

export function useRealtime() {
  return useContext(RealtimeContext);
}
