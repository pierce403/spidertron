(() => {
  const copyBtn = document.getElementById("copy-clone-btn");
  const cmdEl = document.getElementById("clone-command");
  const statusEl = document.getElementById("copy-status");
  if (!copyBtn || !cmdEl || !statusEl) return;

  copyBtn.addEventListener("click", async () => {
    const text = cmdEl.textContent.trim();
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
      statusEl.textContent = "Copied git clone command to clipboard.";
      copyBtn.textContent = "Copied";
      window.setTimeout(() => {
        copyBtn.textContent = "Copy command";
      }, 2000);
    } catch {
      statusEl.textContent = "Select and copy the command above manually.";
    }
  });
})();
