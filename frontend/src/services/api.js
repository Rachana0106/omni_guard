// Centralized API and Authorization Header Helper for OMNI-GUARD

export const API_BASE = (
  import.meta.env.VITE_API_BASE_URL ||
  (import.meta.env.DEV ? "http://localhost:8000" : "https://omni-guard-b9p1.onrender.com")
).replace(/\/+$/, "");

/**
 * Retrieves the active JWT token from sessionStorage (admin priority) or localStorage.
 */
export function getAuthToken() {
  try {
    const adminToken = sessionStorage.getItem("omniAdminToken");
    if (adminToken) return adminToken;
    return localStorage.getItem("omniToken") || "";
  } catch {
    return "";
  }
}

/**
 * Returns an HTTP headers object including the Authorization Bearer header.
 */
export function getAuthHeaders(customHeaders = {}) {
  const headers = { ...customHeaders };
  const token = getAuthToken();
  if (token) {
    headers["Authorization"] = `Bearer ${token}`;
  }
  return headers;
}

/**
 * Wrapper around window.fetch that injects Authorization headers automatically.
 */
export async function omniFetch(url, options = {}) {
  const fullUrl = url.startsWith("http") ? url : `${API_BASE}${url.startsWith("/") ? "" : "/"}${url}`;
  
  const headers = getAuthHeaders(options.headers || {});
  
  // Auto-set Content-Type to JSON if body is a string and not FormData
  if (options.body && typeof options.body === "string" && !headers["Content-Type"]) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(fullUrl, {
    ...options,
    headers,
  });

  return response;
}
