(function () {
  "use strict";

  var SAMPLE_REGISTER = JSON.stringify(
    {
      username: "vikas_demo",
      email: "vikas.demo@example.com",
      password: "Strong@Password1",
      fullName: "Vikas Indla"
    },
    null,
    2
  );

  function buildModal() {
    if (document.getElementById("auth-guide-backdrop")) {
      return document.getElementById("auth-guide-backdrop");
    }

    var backdrop = document.createElement("div");
    backdrop.id = "auth-guide-backdrop";
    backdrop.className = "auth-guide-backdrop";
    backdrop.hidden = true;

    backdrop.innerHTML =
      '<div class="auth-guide-modal" role="dialog" aria-modal="true" aria-labelledby="auth-guide-title">' +
      '  <div class="auth-guide-modal-header">' +
      '    <h2 id="auth-guide-title">How to Use &amp; Test This API (Step-by-Step)</h2>' +
      '    <button type="button" class="auth-guide-close" id="auth-guide-close-btn">Close</button>' +
      "  </div>" +
      '  <div class="auth-guide-modal-body">' +
      '    <div class="auth-guide-step">' +
      "      <strong>Step 1 — Register an account (POST /auth/register)</strong><br />" +
      "      Open <code>Authentication &amp; Sessions</code> -&gt; <code>POST /auth/register</code> -&gt; click <b>Try it out</b> -&gt; click <b>Execute</b>. " +
      "      (A valid sample body is pre-filled, or change the username/email if already taken.)" +
      '      <pre class="auth-guide-code" id="auth-guide-sample-json"></pre>' +
      '      <button type="button" class="auth-guide-secondary-btn" id="auth-guide-copy-btn">Copy Sample Register JSON</button>' +
      "    </div>" +
      '    <div class="auth-guide-step">' +
      "      <strong>Step 2 — Log in to get a JWT (POST /auth/login)</strong><br />" +
      "      Open <code>POST /auth/login</code> -&gt; click <b>Try it out</b> -&gt; enter your username/email + password (leave <code>clientId</code> blank) -&gt; click <b>Execute</b>." +
      "    </div>" +
      '    <div class="auth-guide-step">' +
      "      <strong>Step 3 — Copy your accessToken &amp; click Authorize</strong><br />" +
      "      From the <code>200 OK</code> response JSON, copy <code>data.accessToken</code>. Click Swagger's green <b>Authorize</b> button, paste <b>only the token</b> (without typing <code>Bearer</code>) into <code>BearerAuthentication</code>, and click <b>Authorize</b> -&gt; <b>Close</b>." +
      "    </div>" +
      '    <div class="auth-guide-step">' +
      "      <strong>Step 4 — Call protected endpoints</strong><br />" +
      "      Run <code>GET /auth/me</code>, <code>GET /user/profile</code>, <code>GET /auth/sessions</code>, <code>POST /auth/mfa/setup</code>, or <code>POST /auth/logout</code>." +
      "    </div>" +
      '    <div class="auth-guide-footer">' +
      '      <button type="button" class="auth-guide-inline-btn" id="auth-guide-jump-reg">Jump to Register</button>' +
      '      <button type="button" class="auth-guide-inline-btn" id="auth-guide-jump-login">Jump to Login</button>' +
      '      <a class="auth-guide-secondary-btn" href="/how-to-use.html">Open Full Interactive Guide &amp; Live Tester</a>' +
      "    </div>" +
      "  </div>" +
      "</div>";

    document.body.appendChild(backdrop);
    document.getElementById("auth-guide-sample-json").textContent = SAMPLE_REGISTER;

    function closeModal() {
      backdrop.hidden = true;
    }

    backdrop.addEventListener("click", function (e) {
      if (e.target === backdrop) {
        closeModal();
      }
    });
    document.getElementById("auth-guide-close-btn").addEventListener("click", closeModal);
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && !backdrop.hidden) {
        closeModal();
      }
    });

    document.getElementById("auth-guide-copy-btn").addEventListener("click", function () {
      var btn = this;
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(SAMPLE_REGISTER).then(function () {
          btn.textContent = "Copied!";
          setTimeout(function () {
            btn.textContent = "Copy Sample Register JSON";
          }, 1800);
        });
      }
    });

    document.getElementById("auth-guide-jump-reg").addEventListener("click", function () {
      closeModal();
      window.location.hash = "#/Authentication%20%26%20Sessions/register";
    });
    document.getElementById("auth-guide-jump-login").addEventListener("click", function () {
      closeModal();
      window.location.hash = "#/Authentication%20%26%20Sessions/login";
    });

    return backdrop;
  }

  function openModal() {
    var modal = buildModal();
    modal.hidden = false;
  }

  function injectGuideButtons() {
    var topbar = document.querySelector(".swagger-ui .topbar-wrapper");
    if (topbar && !document.getElementById("auth-guide-topbar-btn")) {
      var topBtn = document.createElement("button");
      topBtn.id = "auth-guide-topbar-btn";
      topBtn.type = "button";
      topBtn.className = "auth-guide-topbar-btn";
      topBtn.textContent = "? How to Use / Test";
      topBtn.addEventListener("click", openModal);
      topbar.appendChild(topBtn);
    }

    var authWrapper = document.querySelector(".swagger-ui .auth-wrapper");
    if (authWrapper && !document.getElementById("auth-guide-inline-btn")) {
      var inlineBtn = document.createElement("button");
      inlineBtn.id = "auth-guide-inline-btn";
      inlineBtn.type = "button";
      inlineBtn.className = "auth-guide-inline-btn";
      inlineBtn.textContent = "? How to Test (4 Steps)";
      inlineBtn.addEventListener("click", openModal);
      authWrapper.insertBefore(inlineBtn, authWrapper.firstChild);
    }

    var infoBlock = document.querySelector(".swagger-ui .information-container");
    if (infoBlock && !document.getElementById("auth-guide-banner")) {
      var banner = document.createElement("div");
      banner.id = "auth-guide-banner";
      banner.className = "auth-guide-banner";
      banner.innerHTML =
        '<div><strong>New here?</strong> First create an account via <code>POST /auth/register</code>, log in with <code>POST /auth/login</code>, then paste <code>accessToken</code> into <b>Authorize</b>.</div>' +
        '<div class="auth-guide-banner-actions">' +
        '  <button type="button" class="auth-guide-inline-btn" id="auth-guide-banner-btn">Show Step-by-Step Guide</button>' +
        '  <a class="auth-guide-secondary-btn" href="/how-to-use.html">Interactive Tester &amp; Docs</a>' +
        "</div>";
      infoBlock.insertAdjacentElement("afterend", banner);
      document.getElementById("auth-guide-banner-btn").addEventListener("click", openModal);
    }
  }

  var observer = new MutationObserver(function () {
    injectGuideButtons();
  });

  window.addEventListener("DOMContentLoaded", function () {
    injectGuideButtons();
    observer.observe(document.body, { childList: true, subtree: true });
  });
})();
