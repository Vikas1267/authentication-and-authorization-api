(function () {
  "use strict";

  var origin = window.location.origin;
  var accessToken = "";

  var uniqueSuffix = Math.floor(1000 + Math.random() * 9000);
  var defaultUser = "demo_user_" + uniqueSuffix;
  document.getElementById("demo-username").value = defaultUser;
  document.getElementById("demo-email").value = defaultUser + "@example.com";

  var outputEl = document.getElementById("tester-output");
  var copyBtn = document.getElementById("btn-copy-token");
  var healthEl = document.getElementById("health-status");

  function showOutput(label, status, data) {
    outputEl.textContent = label + " (HTTP " + status + ")\n" + JSON.stringify(data, null, 2);
  }

  document.getElementById("check-health-btn").addEventListener("click", function () {
    healthEl.hidden = false;
    healthEl.textContent = "Checking " + origin + "/health ...";
    fetch("/health", { cache: "no-store" })
      .then(function (r) {
        return r.json().then(function (j) {
          healthEl.textContent = "HTTP " + r.status + " -> " + JSON.stringify(j);
        });
      })
      .catch(function (err) {
        healthEl.textContent = "Request failed: " + err.message;
      });
  });

  document.getElementById("btn-register").addEventListener("click", function () {
    var payload = {
      username: document.getElementById("demo-username").value.trim(),
      email: document.getElementById("demo-email").value.trim(),
      password: document.getElementById("demo-password").value,
      fullName: document.getElementById("demo-fullname").value.trim()
    };
    fetch("/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    })
      .then(function (r) {
        return r.json().then(function (j) {
          showOutput("POST /auth/register", r.status, j);
        });
      })
      .catch(function (err) {
        outputEl.textContent = "Error: " + err.message;
      });
  });

  document.getElementById("btn-login").addEventListener("click", function () {
    var payload = {
      usernameOrEmail: document.getElementById("demo-username").value.trim(),
      password: document.getElementById("demo-password").value
    };
    fetch("/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    })
      .then(function (r) {
        return r.json().then(function (j) {
          if (j && j.data && j.data.accessToken) {
            accessToken = j.data.accessToken;
            copyBtn.hidden = false;
          }
          showOutput("POST /auth/login", r.status, j);
        });
      })
      .catch(function (err) {
        outputEl.textContent = "Error: " + err.message;
      });
  });

  document.getElementById("btn-me").addEventListener("click", function () {
    if (!accessToken) {
      outputEl.textContent = 'Run "2. Login" first to get an accessToken.';
      return;
    }
    fetch("/auth/me", {
      headers: { Authorization: "Bearer " + accessToken }
    })
      .then(function (r) {
        return r.json().then(function (j) {
          showOutput("GET /auth/me", r.status, j);
        });
      })
      .catch(function (err) {
        outputEl.textContent = "Error: " + err.message;
      });
  });

  copyBtn.addEventListener("click", function () {
    if (accessToken && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(accessToken).then(function () {
        copyBtn.textContent = "Copied accessToken!";
        setTimeout(function () {
          copyBtn.textContent = "Copy accessToken";
        }, 1800);
      });
    }
  });

  var snippets = {
    frontend:
      "// 1. Log in from React / Next.js / Vue (add your frontend URL to CORS_ALLOWED_ORIGINS)\n" +
      'const res = await fetch("' + origin + '/auth/login", {\n' +
      '  method: "POST",\n' +
      '  headers: { "Content-Type": "application/json" },\n' +
      '  body: JSON.stringify({ usernameOrEmail: "vikas_demo", password: "Strong@Password1" })\n' +
      "});\n" +
      "const { data } = await res.json();\n" +
      "// Pass data.accessToken in Authorization: Bearer <token> to your backend APIs",
    spring:
      "# application.yml on any Spring Boot microservice\n" +
      "spring:\n" +
      "  security:\n" +
      "    oauth2:\n" +
      "      resourceserver:\n" +
      "        jwt:\n" +
      "          issuer-uri: " + origin,
    node:
      'import { createRemoteJWKSet, jwtVerify } from "jose";\n\n' +
      'const ISSUER = "' + origin + '";\n' +
      "const JWKS = createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));\n\n" +
      "export async function requireAuth(req, res, next) {\n" +
      '  const token = req.headers.authorization?.replace(/^Bearer\\s+/i, "");\n' +
      "  const { payload } = await jwtVerify(token, JWKS, { issuer: ISSUER, algorithms: [\"RS256\"] });\n" +
      "  req.user = payload;\n" +
      "  next();\n" +
      "}",
    nginx:
      "location = /_auth_verify {\n" +
      "    internal;\n" +
      "    proxy_pass " + origin + "/auth/verify;\n" +
      "    proxy_pass_request_body off;\n" +
      '    proxy_set_header Content-Length "";\n' +
      '    proxy_set_header X-Api-Key "ak_live_your_gateway_api_key";\n' +
      "    proxy_set_header Authorization $http_authorization;\n" +
      "}"
  };

  var snippetBox = document.getElementById("snippet-box");
  var tabBtns = document.querySelectorAll(".tab-btn");
  function selectTab(name) {
    snippetBox.textContent = snippets[name] || "";
    tabBtns.forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-tab") === name);
    });
  }
  tabBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      selectTab(btn.getAttribute("data-tab"));
    });
  });
  selectTab("frontend");
})();
