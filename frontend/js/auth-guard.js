async function ensureAuthenticated() {
  try {
    const response = await fetch("http://localhost:5000/api/auth/me", {
      method: "GET",
      credentials: "include"
    });
    if (!response.ok) {
      window.location.href = "login.html";
      return null;
    }

    return response.json();
  } catch (error) {
    window.location.href = "login.html";
    return null;
  }
}

function roleAllowed(role, allowedRoles) {
  return allowedRoles.includes(role);
}
