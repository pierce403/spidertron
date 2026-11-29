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
        window.setTimeout(() => { button.textContent = originalLabel; }, 2000);
      } catch {
        status.textContent = "Select and copy the command above manually.";
      }
    });
  }
  const tabs = [...document.querySelectorAll("[data-demo-tab]")];
  function selectTab(selected, focus = false) {
    for (const tab of tabs) {
      const active = tab === selected;
      tab.setAttribute("aria-selected", String(active));
      tab.tabIndex = active ? 0 : -1;
      const panel = document.getElementById(tab.getAttribute("aria-controls"));
      if (panel) panel.hidden = !active;
    }
    if (focus) selected.focus();
  }
  for (const [index, tab] of tabs.entries()) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", event => {
      let next;
      if (event.key === "ArrowRight") next = (index + 1) % tabs.length;
      if (event.key === "ArrowLeft") next = (index - 1 + tabs.length) % tabs.length;
      if (event.key === "Home") next = 0;
      if (event.key === "End") next = tabs.length - 1;
      if (next !== undefined) { event.preventDefault(); selectTab(tabs[next], true); }
    });
  }
  const requests = [
    { raw: "GET /api/profile HTTP/1.1\nHost: demo.local\nAccept: application/json\nX-Request-ID: demo-001", actor: "you / manual exploration" },
    { raw: 'POST /api/login HTTP/1.1\nHost: demo.local\nContent-Type: application/json\nContent-Length: 37\n\n{"username":"demo","password":"demo"}', actor: "you / manual exploration" },
    { raw: "GET /api/users/42 HTTP/1.1\nHost: demo.local\nAccept: application/json\nx-CuStOm-CaSe: preserved", actor: "agent-01 / authorization checks" },
    { raw: "GET /api/export HTTP/1.1\nHost: demo.local\nAccept: application/json\nX-Request-ID: demo-004", actor: "agent-01 / authorization checks" },
  ];
  for (const button of document.querySelectorAll("[data-request]")) {
    button.addEventListener("click", () => {
      const request = requests[Number(button.dataset.request)];
      if (!request) return;
      document.getElementById("history-request").textContent = request.raw;
      document.getElementById("request-attribution").textContent = request.actor;
      for (const row of document.querySelectorAll("[data-history-row]")) row.classList.toggle("selected", row.dataset.historyRow === button.dataset.request);
      for (const peer of document.querySelectorAll("[data-request]")) peer.setAttribute("aria-pressed", String(peer === button));
    });
  }
  const forward = document.getElementById("demo-forward");
  let forwarded = false;
  forward?.addEventListener("click", () => {
    forwarded = !forwarded;
    document.querySelector(".intercept-state").textContent = forwarded ? "Example forwarded" : "Request held";
    document.getElementById("forward-status").textContent = forwarded ? "Example response: HTTP/1.1 200 OK. No network request was made." : "This is a local preview. No request is sent.";
    forward.textContent = forwarded ? "Reset example" : "Forward example";
  });
  document.getElementById("demo-replay")?.addEventListener("click", () => {
    document.getElementById("replay-status").textContent = "Example response: HTTP/1.1 403 Forbidden. Captured under agent-01 / authorization checks.";
  });
})();
