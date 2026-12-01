import { createContext, useCallback, useContext, useEffect, useMemo, useState } from "react";
import { API_BASE, getAuthToken } from "../services/api";

export const THEME_STORAGE_KEY = "omniThemeMode";

export function normalizeThemeMode(value) {
  const v = String(value || "").trim().toLowerCase();
  if (v === "light") return "light";
  if (v === "system") return "system";
  return "dark";
}

export function getSystemTheme() {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return "dark";
  }
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

function applyThemeToDocument(resolvedTheme) {
  if (typeof document === "undefined") return;
  const root = document.documentElement;
  root.setAttribute("data-theme", resolvedTheme);
  root.style.colorScheme = resolvedTheme;
}

const ThemeContext = createContext(null);

export function ThemeProvider({ children }) {
  const [themeMode, setThemeModeState] = useState(() => {
    try {
      const saved = localStorage.getItem(THEME_STORAGE_KEY);
      return saved ? normalizeThemeMode(saved) : "dark";
    } catch {
      return "dark";
    }
  });

  const [systemTheme, setSystemTheme] = useState(() => getSystemTheme());

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const handleChange = (e) => {
      setSystemTheme(e.matches ? "dark" : "light");
    };
    if (media.addEventListener) {
      media.addEventListener("change", handleChange);
      return () => media.removeEventListener("change", handleChange);
    }
    media.addListener(handleChange);
    return () => media.removeListener(handleChange);
  }, []);

  const resolvedTheme = themeMode === "light" ? "light" : "dark";

  useEffect(() => {
    applyThemeToDocument(resolvedTheme);
  }, [resolvedTheme]);

  const persistBackendTheme = useCallback(async (mode) => {
    const token = getAuthToken();
    if (!token) return;
    try {
      await fetch(`${API_BASE}/api/settings`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ theme: mode }),
      });
    } catch {
      // localStorage remains authoritative fallback
    }
  }, []);

  const setThemeMode = useCallback(
    (nextMode, { syncBackend = false } = {}) => {
      const normalized = normalizeThemeMode(nextMode);
      setThemeModeState(normalized);
      try {
        localStorage.setItem(THEME_STORAGE_KEY, normalized);
      } catch {
        // ignore storage errors
      }
      if (syncBackend) {
        persistBackendTheme(normalized);
      }
    },
    [persistBackendTheme]
  );

  const toggleTheme = useCallback(() => {
    const next = resolvedTheme === "dark" ? "light" : "dark";
    setThemeMode(next, { syncBackend: true });
  }, [resolvedTheme, setThemeMode]);

  // Hydrate theme from backend user settings if user has no local override yet
  useEffect(() => {
    const token = getAuthToken();
    if (!token) return;
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch(`${API_BASE}/api/settings`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        if (!res.ok || cancelled) return;
        const data = await res.json();
        if (data?.theme && ["light", "dark", "system"].includes(String(data.theme).toLowerCase())) {
          const localSaved = localStorage.getItem(THEME_STORAGE_KEY);
          if (!localSaved) {
            setThemeMode(data.theme, { syncBackend: false });
          }
        }
      } catch {
        // ignore
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [setThemeMode]);

  const value = useMemo(
    () => ({
      themeMode,
      resolvedTheme,
      systemTheme,
      isDark: resolvedTheme === "dark",
      isLight: resolvedTheme === "light",
      setThemeMode,
      toggleTheme,
    }),
    [themeMode, resolvedTheme, systemTheme, setThemeMode, toggleTheme]
  );

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) {
    throw new Error("useTheme must be used within a ThemeProvider");
  }
  return ctx;
}
