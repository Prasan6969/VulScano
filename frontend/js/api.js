const API_BASE_URL = (() => {
  if (window.VULSCANO_API_BASE_URL) {
    return window.VULSCANO_API_BASE_URL;
  }

  const protocol = window.location.protocol === "https:" ? "https:" : "http:";
  const host = window.location.hostname || "127.0.0.1";
  return `${protocol}//${host}:5000`;
})();

function getCookie(name) {
  const cookies = document.cookie ? document.cookie.split("; ") : [];
  for (const item of cookies) {
    const [key, ...rest] = item.split("=");
    if (key === name) {
      return decodeURIComponent(rest.join("="));
    }
  }
  return "";
}

async function fetchCsrfToken() {
  const response = await fetch(`${API_BASE_URL}/api/auth/csrf`, {
    method: "GET",
    credentials: "include"
  });
  if (!response.ok) {
    throw new Error("Unable to initialize security token. Please try again.");
  }
}

async function apiRequest(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("Content-Type", "application/json");

  const csrfToken = getCookie("public_csrf");
  if (csrfToken) {
    headers.set("X-CSRF-TOKEN", csrfToken);
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 15000);

  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...options,
    headers,
    credentials: "include",
    signal: controller.signal
  });
  clearTimeout(timeout);

  return response;
}

async function parseJsonSafe(response) {
  const contentType = response.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    const fallbackText = await response.text();
    return fallbackText ? { message: fallbackText } : {};
  }
  return response.json();
}

async function ensurePublicCsrf() {
  if (getCookie("public_csrf")) {
    return;
  }
  await fetchCsrfToken();

  if (!getCookie("public_csrf")) {
    throw new Error(
      "Security cookie was not set. Open frontend over http://localhost:<port> or http://127.0.0.1:<port>, and use the same host as the backend."
    );
  }
}
