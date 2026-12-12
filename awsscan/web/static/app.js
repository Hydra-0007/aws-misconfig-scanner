// Small helpers for the dashboard. Loaded from this server only (see the CSP header).
(function () {
  "use strict";

  // Show or hide secret fields.
  document.querySelectorAll("[data-toggle-secret]").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(button.getAttribute("data-toggle-secret"));
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
      button.setAttribute("aria-pressed", show ? "true" : "false");
    });
  });

  // Ask before cancelling or deleting.
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) event.preventDefault();
    });
  });

  // Apply filters as soon as a drop-down changes.
  document.querySelectorAll("select[data-autosubmit]").forEach(function (select) {
    select.addEventListener("change", function () { select.form.submit(); });
  });

  // Region picker: show the list only when "Only these regions" is chosen.
  var regionList = document.getElementById("region-list");
  function syncRegions() {
    var chosen = document.querySelector("input[name=region_mode]:checked");
    if (regionList) regionList.hidden = !(chosen && chosen.value === "selected");
  }
  document.querySelectorAll("input[name=region_mode]").forEach(function (radio) {
    radio.addEventListener("change", syncRegions);
  });
  syncRegions();

  // Disable the submit button while the keys are being checked.
  document.querySelectorAll("form[data-busy-text]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector("button[type=submit]");
      if (button) {
        button.textContent = form.getAttribute("data-busy-text");
        setTimeout(function () { button.disabled = true; }, 0);
      }
    });
  });

  // Live scan progress.
  var box = document.getElementById("scan-progress");
  if (box) {
    var url = box.getAttribute("data-status-url");
    var bar = box.querySelector("progress");
    function setField(name, value) {
      box.querySelectorAll("[data-field=" + name + "]").forEach(function (el) { el.textContent = value; });
    }
    function poll() {
      fetch(url, { headers: { Accept: "application/json" }, cache: "no-store" })
        .then(function (response) { return response.json(); })
        .then(function (s) {
          if (s.status !== "queued" && s.status !== "running") {
            window.location.reload();
            return;
          }
          bar.value = s.progress;
          setField("percent", Math.floor(s.progress) + "%");
          setField("checks", s.checks_done + " of " + (s.checks_total || "?") + " checks");
          setField("current", s.current_check || "starting…");
          setField("failed", s.failed.toLocaleString());
          setField("passed", s.passed.toLocaleString());
          setField("duration", s.duration);
          Object.keys(s.by_severity).forEach(function (sev) {
            setField("sev-" + sev, s.by_severity[sev].toLocaleString());
          });
          setTimeout(poll, 2000);
        })
        .catch(function () { setTimeout(poll, 5000); });
    }
    setTimeout(poll, 1500);
  }
})();
