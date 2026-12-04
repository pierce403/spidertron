// Exercise the real desktop UI against the 100,000-endpoint synthetic project.
(async () => {
  const select = (selector) => document.querySelector(selector);
  const buttons = () => [...document.querySelectorAll("button")];
  const wait = async (condition, description) => {
    const start = performance.now();
    while (!condition()) {
      if (performance.now() - start > 30000) throw new Error(description + "; focus=" + document.activeElement?.outerHTML.slice(0, 200) + "; scroll=" + document.querySelector(".tree-list")?.scrollTop);
      await new Promise(resolve => setTimeout(resolve, 15));
    }
  };
  const paint = () => new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const press = key => document.activeElement.dispatchEvent(new KeyboardEvent("keydown", {key, bubbles: true, cancelable: true}));
  const row = () => select(".tree-row");
  const focusLabel = () => document.activeElement?.querySelector(".tree-label")?.textContent.trim();
  await wait(() => select('button[title*="Site Map"]'), "Site Map navigation unavailable");
  const opened = performance.now();
  select('button[title*="Site Map"]').click();
  await wait(() => row() && document.body.textContent.includes("100101 nodes"), "Missing full project count");
  await paint();
  const openedMs = Math.round(performance.now() - opened);
  const host = row();
  host.focus();
  const started = performance.now();
  buttons().find(button => button.textContent.trim() === "Expand All").click();
  const viewport = select(".tree-list");
  await wait(() => viewport.scrollHeight >= 100101 * 28, "Expanded extent omitted endpoints");
  await paint();
  const expandedMs = Math.round(performance.now() - started);
  const mounted = () => viewport.querySelectorAll(".tree-row").length;
  const maxRows = () => Math.ceil(viewport.clientHeight / 28) + 10;
  const assertBound = () => {
    if (mounted() > maxRows()) throw new Error("Rendered " + mounted() + " rows at height " + viewport.clientHeight);
  };
  assertBound();
  if (viewport.clientHeight < 4 * 28) throw new Error("Tree viewport too short: " + viewport.clientHeight);
  const initialHeight = viewport.clientHeight;
  viewport.style.maxHeight = Math.floor(initialHeight / 2) + "px";
  await paint();
  assertBound();
  viewport.style.maxHeight = "";
  await wait(() => viewport.clientHeight === initialHeight, "Viewport did not grow");
  await paint();
  host.focus();
  press("PageDown");
  await wait(() => Number(document.activeElement.closest("[data-row-index]")?.dataset.rowIndex) === Math.floor(initialHeight / 28),
    "PageDown missed a viewport");
  press("PageUp");
  await wait(() => document.activeElement === host, "PageUp missed the host");
  const moved = performance.now();
  press("End");
  await wait(() => focusLabel() === "endpoint-099999", "End missed last saved endpoint");
  await paint();
  const endMs = Math.round(performance.now() - moved);
  const mountedAtEnd = mounted();
  assertBound();
  press("ArrowUp");
  await wait(() => focusLabel() === "endpoint-099899", "ArrowUp missed previous endpoint");
  press("Enter");
  await wait(() => document.activeElement?.getAttribute("aria-selected") === "true", "Enter did not select endpoint");
  const selected = document.activeElement;
  // A long mouse scroll must preserve the focused element for keyboard and context-menu users.
  viewport.scrollTop = 0;
  await wait(() => viewport.querySelector('[data-row-index="0"]'), "First row missing after scroll");
  if (document.activeElement !== selected || !selected.isConnected) throw new Error("Lost focus on scroll");
  assertBound();
  press("Home");
  await wait(() => focusLabel()?.includes("tree.fixture.invalid"), "Home failed to return to host");
  // Open a different row with the mouse. Escape must restore that row after a long scroll.
  const menuRow = viewport.querySelector('[data-row-index="1"] .tree-row');
  menuRow.dispatchEvent(new MouseEvent("contextmenu", {bubbles: true, cancelable: true}));
  await wait(() => document.activeElement.getAttribute("role") === "menuitem", "Menu focus missing");
  viewport.scrollTop = viewport.scrollHeight;
  await wait(() => viewport.querySelector('[data-row-index="100100"]'), "Did not reach last row");
  if (!menuRow.isConnected) throw new Error("Scrolled menu lost its origin");
  press("Escape");
  await wait(() => document.activeElement === menuRow, "Escape missed the original directory");
  buttons().find(button => button.textContent.trim() === "Collapse All").click();
  await paint();
  if (mounted() !== 1 || viewport.scrollTop !== 0) {
    throw new Error("Collapse left " + mounted() + " mounted rows at scrollTop " + viewport.scrollTop
      + ", height " + viewport.clientHeight + ", content height " + viewport.scrollHeight);
  }
  return { endpoints: 100000, expandedRows: 100101, viewportHeight: viewport.clientHeight,
    mountedAtEnd, mountedAfterCollapse: mounted(), openedMs, expandedMs, endMs };
})()
