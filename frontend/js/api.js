const API_BASE_URL = window.VULSCANO_API_BASE_URL || "http://127.0.0.1:5000";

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
    return {};
  }
  return response.json();
}
