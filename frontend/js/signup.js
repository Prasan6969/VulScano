const signupForm = document.getElementById("signup-form");
const signupAlert = document.getElementById("signup-alert");

function showSignupAlert(message, isError = false) {
  signupAlert.textContent = message;
  signupAlert.className = `alert ${isError ? "error" : "success"}`;
}

document.addEventListener("DOMContentLoaded", async () => {
  try {
    await ensurePublicCsrf();
  } catch (error) {
    showSignupAlert(error.message || "Unable to connect to auth service.", true);
  }
});

signupForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showSignupAlert("Creating account...", false);

  const payload = {
    full_name: document.getElementById("full_name").value,
    email: document.getElementById("email").value,
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
    confirm_password: document.getElementById("confirm_password").value,
    user_type: document.getElementById("user_type").value
  };

  try {
    await ensurePublicCsrf();

    const response = await apiRequest("/api/auth/signup", {
      method: "POST",
      body: JSON.stringify(payload)
    });

    const data = await parseJsonSafe(response);
    if (!response.ok) {
      if (data.csrf_required) {
        try {
          await fetchCsrfToken();
        } catch (error) {
          showSignupAlert("Session security token refresh failed. Reload and try again.", true);
          return;
        }
      }
      showSignupAlert(data.message || "Signup failed", true);
      return;
    }

    showSignupAlert("Signup successful. Redirecting to login...", false);
    setTimeout(() => {
      window.location.href = "login.html?registered=1";
    }, 1000);
  } catch (error) {
    const message = error.name === "AbortError"
      ? "Request timed out. Please check backend/server and try again."
      : "Network error. Could not create account.";
    showSignupAlert(message, true);
  }
});
