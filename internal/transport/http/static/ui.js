"use strict";

const editor = document.querySelector("dialog[data-dialog-close]");
if (editor && typeof editor.showModal === "function") {
  editor.removeAttribute("open");
  editor.showModal();
  editor.addEventListener("cancel", (event) => {
    event.preventDefault();
    window.location.replace(editor.dataset.dialogClose);
  });
}

for (const toggle of document.querySelectorAll("[data-password-toggle]")) {
  const input = document.getElementById(toggle.dataset.passwordToggle);
  if (!input) {
    continue;
  }
  toggle.hidden = false;
  toggle.addEventListener("click", () => {
    const show = input.type === "password";
    input.type = show ? "text" : "password";
    toggle.toggleAttribute("data-visible", show);
    toggle.title = show ? "Hide password" : "Show password";
    toggle.setAttribute("aria-label", toggle.title);
  });
}

document.addEventListener("submit", (event) => {
  const prompt = event.submitter?.dataset.confirm;
  if (prompt && !window.confirm(prompt)) {
    event.preventDefault();
  }
});
for (const button of document.querySelectorAll("button[data-confirm]")) {
  button.hidden = false;
}
