(() => {
  "use strict";

  for (const button of document.querySelectorAll("[data-copy-target]")) {
    const command = document.getElementById(button.dataset.copyTarget);
    const status = document.getElementById(button.dataset.copyStatus);
    if (!command || !status) continue;

    const label = button.dataset.copyLabel || "command";
    const originalLabel = button.textContent;

    button.addEventListener("click", async () => {
      try {
        if (navigator.clipboard?.writeText) {
          await navigator.clipboard.writeText(command.textContent.trim());
        } else {
          const selection = window.getSelection();
          if (!selection) throw new Error("Selection is unavailable");
          const range = document.createRange();
          range.selectNodeContents(command);
          selection.removeAllRanges();
          selection.addRange(range);
          const copied = document.execCommand("copy");
          selection.removeAllRanges();
          if (!copied) throw new Error("Copy was declined");
        }

        status.textContent = `Copied ${label}.`;
        button.textContent = "Copied";
        window.setTimeout(() => {
          button.textContent = originalLabel;
        }, 2000);
      } catch {
        status.textContent = "Select and copy the command manually.";
      }
    });
  }
})();
