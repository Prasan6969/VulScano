const loginForm = document.getElementById("login-form");
const loginAlert = document.getElementById("login-alert");
const captchaWrap = document.getElementById("captcha-wrap");
const togglePassword = document.getElementById("toggle-password");
const passwordInput = document.getElementById("password");

function showLoginAlert(message, isError = false) {
  loginAlert.textContent = message;
  loginAlert.className = `alert ${isError ? "error" : "success"}`;
}

document.addEventListener("DOMContentLoaded", async () => {
  try {
    await ensurePublicCsrf();
  } catch (error) {
    showLoginAlert(error.message || "Unable to connect to auth service.", true);
  }

  const urlParams = new URLSearchParams(window.location.search);
  if (urlParams.get("registered") === "1") {
    showLoginAlert("Registration successful. Please login with your credentials.", false);
  }
});

togglePassword.addEventListener("click", () => {
  passwordInput.type = passwordInput.type === "password" ? "text" : "password";
  togglePassword.textContent = passwordInput.type === "password" ? "Show" : "Hide";
});

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showLoginAlert("Signing in...", false);

  const payload = {
    identity: document.getElementById("identity").value,
    password: document.getElementById("password").value,
    remember_me: document.getElementById("remember_me").checked,
    captcha_answer: document.getElementById("captcha_answer").value
  };

  try {
    await ensurePublicCsrf();

    const response = await apiRequest("/api/auth/login", {
      method: "POST",
      body: JSON.stringify(payload)
    });
    const data = await parseJsonSafe(response);

    if (!response.ok) {
      if (data.captcha_required) {
        captchaWrap.classList.remove("hidden");
      }
      showLoginAlert(data.message || "Login failed", true);
      return;
    }

    showLoginAlert("Login successful. Redirecting...", false);
    setTimeout(() => {
      const redirectMap = {
        "/dashboard/app": "dashboard.html",
        "/dashboard/admin": "dashboard-admin.html"
      };
      window.location.href = redirectMap[data.redirect_to] || "dashboard.html";
    }, 700);
  } catch (error) {
    const message = error.name === "AbortError"
      ? "Request timed out. Please check backend/server and try again."
      : "Network error. Could not login.";
    showLoginAlert(message, true);
  }
});
