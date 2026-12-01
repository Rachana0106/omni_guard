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
  const reconnectTimerRef = useRef(null);
  const retryDelayRef = useRef(1500);
  const connectingRef = useRef(false);
  const unmountedRef = useRef(false);

  const clearReconnectTimer = () => {
    if (reconnectTimerRef.current) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  };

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
    unmountedRef.current = false;
    if (typeof window !== "undefined" && "serviceWorker" in navigator) {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    }

    const scheduleReconnect = () => {
      if (unmountedRef.current || reconnectTimerRef.current) return;
      const token = getAuthToken();
      const isLoggedIn = localStorage.getItem("omniLoggedIn") === "true";
      if (!token || !isLoggedIn) return;

      const delay = retryDelayRef.current;
      retryDelayRef.current = Math.min(delay * 2, 30000);
      reconnectTimerRef.current = setTimeout(() => {
        reconnectTimerRef.current = null;
        if (!unmountedRef.current) {
          connectStream();
        }
      }, delay);
    };

    const connectStream = async () => {
      if (unmountedRef.current || connectingRef.current) return;
      clearReconnectTimer();

      if (esRef.current) {
        esRef.current.close();
        esRef.current = null;
      }

      const token = getAuthToken();
      const isLoggedIn = localStorage.getItem("omniLoggedIn") === "true";
      if (!token || !isLoggedIn) {
        retryDelayRef.current = 1500;
        setStreamConnected(false);
        setLiveNotifications([]);
        seenIdsRef.current.clear();
        return;
      }

      connectingRef.current = true;
      let streamUrl;
      try {
        const res = await fetch(`${API_BASE}/api/threats/stream-ticket`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}` },
        });
        if (res.status === 401 || res.status === 403) {
          // Authentication expired/revoked — do not loop retries
          setStreamConnected(false);
          return;
        }
        if (!res.ok) {
          setStreamConnected(false);
          scheduleReconnect();
          return;
        }
        const { ticket } = await res.json();
        if (!ticket || unmountedRef.current) return;
        streamUrl = `${API_BASE}/api/threats/stream?ticket=${encodeURIComponent(ticket)}`;
      } catch {
        setStreamConnected(false);
        scheduleReconnect();
        return;
      } finally {
        connectingRef.current = false;
      }

      const es = new EventSource(streamUrl);
      esRef.current = es;

      es.onopen = () => {
        retryDelayRef.current = 1500;
        setStreamConnected(true);
      };
      es.onerror = () => {
        // Close immediately so EventSource never auto-retries a consumed single-use ticket
        es.close();
        if (esRef.current === es) {
          esRef.current = null;
        }
        setStreamConnected(false);
        scheduleReconnect();
      };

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

    const handleAuthOrStorageChange = () => {
      retryDelayRef.current = 1500;
      clearReconnectTimer();
      connectStream();
    };

    connectStream();
    window.addEventListener("omni-auth-changed", handleAuthOrStorageChange);
    window.addEventListener("storage", handleAuthOrStorageChange);

    return () => {
      unmountedRef.current = true;
      window.removeEventListener("omni-auth-changed", handleAuthOrStorageChange);
      window.removeEventListener("storage", handleAuthOrStorageChange);
      clearReconnectTimer();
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
    clearReconnectTimer();
    retryDelayRef.current = 1500;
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
