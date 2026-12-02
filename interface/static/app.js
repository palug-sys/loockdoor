/* loockdoor — interakcje interfejsu. Bez zewnętrznych bibliotek. */
(function () {
  "use strict";

  const $ = (selector, root) => (root || document).querySelector(selector);
  const $$ = (selector, root) => Array.from((root || document).querySelectorAll(selector));

  function csrfToken() {
    const meta = $('meta[name="csrf-token"]');
    if (meta && meta.content) return meta.content;
    const input = $('input[name="csrf"]');
    return input ? input.value : "";
  }

  /* ----------------------------------------------------------- password eye */
  $$("[data-toggle-password]").forEach((button) => {
    button.addEventListener("click", () => {
      const field = document.getElementById(button.dataset.togglePassword);
      if (!field) return;
      const show = field.type === "password";
      field.type = show ? "text" : "password";
      button.setAttribute("aria-label", show ? "Ukryj hasło" : "Pokaż hasło");
      button.classList.toggle("is-active", show);
    });
  });

  /* --------------------------------------------------------------- dialogs */
  $$("[data-open-dialog]").forEach((trigger) => {
    trigger.addEventListener("click", () => {
      const dialog = document.getElementById(trigger.dataset.openDialog);
      if (!dialog) return;
      if (typeof dialog.showModal === "function") dialog.showModal();
      else dialog.setAttribute("open", "");
      const focusable = dialog.querySelector("input, select, textarea, button");
      if (focusable) window.setTimeout(() => focusable.focus(), 40);
    });
  });

  $$("[data-close-dialog]").forEach((button) => {
    button.addEventListener("click", () => {
      const dialog = button.closest("dialog");
      if (dialog) dialog.close();
    });
  });

  $$("dialog").forEach((dialog) => {
    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  });

  /* --------------------------------------------------------------- notices */
  $$("[data-dismiss]").forEach((button) => {
    button.addEventListener("click", () => {
      const notice = button.closest(".notice");
      if (notice) notice.remove();
    });
  });

  /* ------------------------------------------------------------- confirm */
  $$("form[data-confirm]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const message = form.dataset.confirm || "Kontynuować?";
      if (!window.confirm(message)) event.preventDefault();
    });
  });

  /* ------------------------------------------------------------ countdown */
  $$("[data-countdown]").forEach((element) => {
    let seconds = parseInt(element.dataset.countdown, 10);
    if (!Number.isFinite(seconds) || seconds < 0) return;
    const value = $("[data-countdown-value]", element);
    const render = () => {
      if (value) value.textContent = seconds;
      if (seconds <= 0) {
        element.classList.add("is-expired");
        const label = $("span", element);
        if (label) label.textContent = "Kod wygasł — wróć do logowania.";
        return;
      }
      seconds -= 1;
      window.setTimeout(render, 1000);
    };
    render();
  });

  /* -------------------------------------------------------------- cooldown */
  $$("[data-cooldown]").forEach((button) => {
    let remaining = parseInt(button.dataset.cooldown, 10);
    if (!Number.isFinite(remaining) || remaining <= 0) return;
    const label = $("[data-cooldown-label]", button);
    button.disabled = true;
    const tick = () => {
      if (remaining <= 0) {
        button.disabled = false;
        if (label) label.textContent = "Wyślij ponownie";
        return;
      }
      if (label) label.textContent = "Wyślij ponownie za " + remaining + " s";
      remaining -= 1;
      window.setTimeout(tick, 1000);
    };
    tick();
  });

  /* --------------------------------------------------------- file selection */
  function formatSize(bytes) {
    if (!Number.isFinite(bytes) || bytes < 0) return "";
    const units = ["B", "KB", "MB", "GB", "TB"];
    let value = bytes;
    let index = 0;
    while (value >= 1024 && index < units.length - 1) {
      value /= 1024;
      index += 1;
    }
    const digits = value >= 100 || index === 0 ? 0 : value >= 10 ? 1 : 2;
    return value.toFixed(digits) + " " + units[index];
  }

  function describeFiles(files) {
    if (!files || !files.length) return "";
    let total = 0;
    const names = [];
    for (let i = 0; i < files.length; i += 1) {
      total += files[i].size || 0;
      if (names.length < 4) names.push(files[i].name);
    }
    const more = files.length > names.length ? " i " + (files.length - names.length) + " więcej" : "";
    return files.length + " plik(ów) · " + formatSize(total) + " — " + names.join(", ") + more;
  }

  $$("input[type=file][data-file-input]").forEach((input) => {
    const form = input.closest("form");
    if (!form) return;
    const box = $("[data-file-selection]", form);
    const update = () => {
      if (!box) return;
      const text = describeFiles(input.files);
      box.hidden = !text;
      box.textContent = text;
    };
    input.addEventListener("change", update);
  });

  /* --------------------------------------------------------------- dropzone */
  $$("[data-dropzone]").forEach((zone) => {
    const form = zone.closest("form");
    const input = $("input[type=file][data-file-input]", form || zone);
    if (!form || !input) return;

    ["dragenter", "dragover"].forEach((name) => {
      zone.addEventListener(name, (event) => {
        event.preventDefault();
        zone.classList.add("is-drag");
      });
    });
    ["dragleave", "dragend"].forEach((name) => {
      zone.addEventListener(name, () => zone.classList.remove("is-drag"));
    });
    zone.addEventListener("drop", (event) => {
      event.preventDefault();
      zone.classList.remove("is-drag");
      const dropped = event.dataTransfer && event.dataTransfer.files;
      if (!dropped || !dropped.length) return;
      try {
        const transfer = new DataTransfer();
        for (let i = 0; i < dropped.length; i += 1) transfer.items.add(dropped[i]);
        input.files = transfer.files;
        input.dispatchEvent(new Event("change", { bubbles: true }));
      } catch (error) {
        // Przeglądarki bez DataTransfer po prostu wymagają wyboru przez pole.
      }
    });
  });

  /* ---------------------------------------------------------- upload XHR */
  $$("form[data-upload]").forEach((form) => {
    form.addEventListener("submit", (event) => {
      const input = $("input[type=file][data-file-input]", form);
      if (!input || !input.files || !input.files.length) {
        event.preventDefault();
        window.alert("Wybierz co najmniej jeden plik.");
        return;
      }
      if (!window.FormData || !window.XMLHttpRequest) return;
      event.preventDefault();

      const submit = $("[data-upload-submit]", form);
      const progress = $("[data-progress]", form);
      const bar = $("[data-progress-bar]", form);
      const label = $("[data-progress-label]", form);
      const dropzone = $("[data-dropzone]", form);
      const buttonText = submit ? submit.innerHTML : "";

      const data = new FormData();
      data.append("csrf", csrfToken());
      data.append("parent_id", (form.querySelector('input[name="parent_id"]') || {}).value || "");
      data.append("next", (form.querySelector('input[name="next"]') || {}).value || "");

      for (let i = 0; i < input.files.length; i += 1) {
        const file = input.files[i];
        data.append("files", file, file.name);
        data.append("relative", file.webkitRelativePath || file.name);
      }

      if (progress) {
        progress.hidden = false;
        progress.classList.remove("is-indeterminate");
      }
      if (bar) bar.style.width = "0%";
      if (label) {
        label.hidden = false;
        label.textContent = "Przygotowywanie szyfrowania…";
      }
      if (submit) {
        submit.disabled = true;
        submit.textContent = "Szyfrowanie…";
      }
      if (dropzone) dropzone.classList.add("is-busy");

      const xhr = new XMLHttpRequest();
      xhr.open("POST", form.action, true);
      xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest");
      xhr.setRequestHeader("X-CSRF-Token", csrfToken());
      xhr.responseType = "json";

      xhr.upload.addEventListener("progress", (progressEvent) => {
        if (!progressEvent.lengthComputable) {
          if (progress) progress.classList.add("is-indeterminate");
          return;
        }
        const percent = Math.min(100, Math.round((progressEvent.loaded / progressEvent.total) * 100));
        if (bar) bar.style.width = percent + "%";
        if (label) {
          label.textContent =
            "Wysyłanie i szyfrowanie: " + percent + "% (" + formatSize(progressEvent.loaded) + ")";
        }
      });

      const finish = () => {
        if (submit) {
          submit.disabled = false;
          submit.innerHTML = buttonText;
        }
        if (dropzone) dropzone.classList.remove("is-busy");
      };

      xhr.addEventListener("load", () => {
        const response = xhr.response || {};
        if (xhr.status >= 200 && xhr.status < 300 && response.ok) {
          if (bar) bar.style.width = "100%";
          if (label) {
            label.textContent =
              "Gotowe: " + response.imported + " plik(ów)" +
              (response.failed ? ", błędy: " + response.failed : "") + ". Odświeżanie…";
          }
          const next = (form.querySelector('input[name="next"]') || {}).value || window.location.pathname;
          const separator = next.indexOf("?") === -1 ? "?" : "&";
          window.setTimeout(() => {
            window.location.href = next.split("#")[0] + separator + "ok=imported";
          }, 500);
          return;
        }
        finish();
        if (progress) progress.hidden = true;
        if (label) label.hidden = true;
        const message = (response && response.error) || "Import nie powiódł się. Spróbuj ponownie.";
        window.alert(message);
      });

      xhr.addEventListener("error", () => {
        finish();
        if (progress) progress.hidden = true;
        if (label) label.hidden = true;
        window.alert("Połączenie z lokalnym serwerem zostało przerwane.");
      });

      xhr.addEventListener("abort", finish);
      xhr.send(data);
    });
  });

  /* --------------------------------------------------------- auto-hide flash */
  $$(".notice-success[data-notice]").forEach((notice) => {
    window.setTimeout(() => {
      notice.style.transition = "opacity .4s";
      notice.style.opacity = "0";
      window.setTimeout(() => notice.remove(), 450);
    }, 6500);
  });

  /* ---------------------------------------------------- OTP digits filter */
  $$('input[inputmode="numeric"]').forEach((input) => {
    input.addEventListener("input", () => {
      const cleaned = input.value.replace(/\D+/g, "").slice(0, 8);
      if (cleaned !== input.value) input.value = cleaned;
    });
  });
})();
