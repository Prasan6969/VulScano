const resetForm = document.getElementById("reset-form");
const resetAlert = document.getElementById("reset-alert");

function showResetAlert(message, isError = false) {
  resetAlert.textContent = message;
  resetAlert.className = `alert ${isError ? "error" : "success"}`;
}

document.addEventListener("DOMContentLoaded", async () => {
  await ensurePublicCsrf();
});

resetForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  showResetAlert("Resetting password...", false);

  const payload = {
    token: document.getElementById("token").value,
    password: document.getElementById("password").value,
    confirm_password: document.getElementById("confirm_password").value
  };

  await ensurePublicCsrf();

  const response = await apiRequest("/api/auth/reset-password", {
    method: "POST",
    body: JSON.stringify(payload)
  });
  const data = await response.json();

  if (!response.ok) {
    showResetAlert(data.message || "Reset failed", true);
    return;
  }

  showResetAlert("Password reset successful. Redirecting to login...", false);
  setTimeout(() => {
    window.location.href = "login.html";
  }, 900);
});
