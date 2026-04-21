const forgotForm = document.getElementById("forgot-form");
const forgotAlert = document.getElementById("forgot-alert");

function showForgotAlert(message, isError = false) {
  forgotAlert.textContent = message;
  forgotAlert.className = `alert ${isError ? "error" : "success"}`;
}

document.addEventListener("DOMContentLoaded", async () => {
  await ensurePublicCsrf();
});

forgotForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showForgotAlert("Requesting reset link...", false);

  const payload = {
    email: document.getElementById("email").value
  };

  await ensurePublicCsrf();

  const response = await apiRequest("/api/auth/forgot-password", {
    method: "POST",
    body: JSON.stringify(payload)
  });
  const data = await response.json();

  if (!response.ok) {
    showForgotAlert(data.message || "Request failed", true);
    return;
  }

  const placeholderToken = data.reset_token_placeholder ? ` Token (dev placeholder): ${data.reset_token_placeholder}` : "";
  showForgotAlert((data.message || "If account exists, reset link sent") + placeholderToken, false);
});
