(() => {
  const buttons = document.querySelectorAll("[data-copy-target]");
  for (const btn of buttons) {
    const targetId = btn.getAttribute("data-copy-target");
    const statusId = btn.getAttribute("data-copy-status");
    const label = btn.getAttribute("data-copy-label") || "command";
    const cmdEl = targetId ? document.getElementById(targetId) : null;
    const statusEl = statusId ? document.getElementById(statusId) : null;
    if (!cmdEl || !statusEl) continue;

    const defaultText = btn.textContent ? btn.textContent.trim() : "Copy command";
    btn.addEventListener("click", async () => {
      const text = (cmdEl.textContent || "").trim();
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(text);
        } else {
          const range = document.createRange();
          range.selectNodeContents(cmdEl);
          const sel = window.getSelection();
          if (sel) {
            sel.removeAllRanges();
            sel.addRange(range);
            document.execCommand("copy");
            sel.removeAllRanges();
          }
        }
        statusEl.textContent = `Copied ${label} to clipboard.`;
        btn.textContent = "Copied";
        window.setTimeout(() => {
          btn.textContent = defaultText;
        }, 2000);
      } catch {
        statusEl.textContent = "Select and copy the command above manually.";
      }
    });
  }
})();
