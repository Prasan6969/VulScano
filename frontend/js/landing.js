const placeholderOptions = [
  "AI-Scan",
  "Port Scan",
  "Vulnerability Detection",
  "Hack Prevention"
];

const scanInput = document.getElementById("scan-input");
const scanForm = document.getElementById("scan-form");

let placeholderIndex = 0;

function rotatePlaceholder() {
  placeholderIndex = (placeholderIndex + 1) % placeholderOptions.length;
  scanInput.setAttribute("placeholder", placeholderOptions[placeholderIndex]);
}

setInterval(rotatePlaceholder, 1000);

scanForm.addEventListener("submit", async (event) => {
  event.preventDefault();

  try {
    const response = await fetch(`${API_BASE_URL}/api/auth/me`, {
      method: "GET",
      credentials: "include"
    });

    if (response.ok) {
      const data = await response.json();
      const map = {
        client_user: "dashboard.html",
        technical_user: "dashboard.html",
        admin: "dashboard-admin.html"
      };
      window.location.href = map[data.role] || "dashboard.html";
      return;
    }
  } catch (error) {
    console.error(error);
  }

  window.location.href = "login.html";
});
