import { existsSync, readFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { compileScript, parse } from "vue/compiler-sfc";
import { createRenderer, nextTick } from "vue";

// Compile the shipped components with the project's existing compiler rather
// than maintaining a second implementation or adding a browser-test dependency.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith(".") && context.parentURL?.startsWith("file:")) {
      const candidate = new URL(`${specifier}.ts`, context.parentURL);
      if (existsSync(candidate)) return nextResolve(candidate.href, context);
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (!url.startsWith("file:") || !/\.(ts|vue)$/.test(url)) return nextLoad(url, context);
    const filename = fileURLToPath(url);
    let source = readFileSync(filename, "utf8");
    if (url.endsWith(".vue")) {
      const { descriptor } = parse(source, { filename });
      source = compileScript(descriptor, {
        id: filename,
        inlineTemplate: true,
        // The test host has no HTML parser; retain normal VNodes for static HTML.
        templateOptions: { compilerOptions: { hoistStatic: false } },
      }).content;
    }
    return {
      format: "module",
      source: ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext } }).outputText,
      shortCircuit: true,
    };
  },
});

export class FakeClock {
  now = 0;
  nextId = 0;
  timers = new Map();
  setTimeout = (callback, delay) => {
    const id = ++this.nextId;
    this.timers.set(id, { callback, at: this.now + delay });
    return id;
  };
  clearTimeout = (id) => this.timers.delete(id);
  async tick(ms) {
    const end = this.now + ms;
    while (true) {
      const next = [...this.timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!next) break;
      this.now = next[1].at;
      this.timers.delete(next[0]);
      next[1].callback();
      await settle();
    }
    this.now = end;
    await settle();
  }
}

export function deferred() {
  let resolve, reject;
  const promise = new Promise((res, rej) => { resolve = res; reject = rej; });
  return { promise, resolve, reject };
}

export async function settle() {
  for (let i = 0; i < 8; i++) await nextTick();
}

// This in-memory Vue renderer has a fixed viewport. Browser fixtures exercise resizing and scrolling.
globalThis.ResizeObserver = class {
  observe(element) { element.clientHeight = 600; element.scrollTop = 0; }
  disconnect() {}
};

function node(type, text = "") {
  return {
    type, text, children: [], parent: null, props: {}, value: "",
    addEventListener() {}, removeEventListener() {}, getRootNode() { return {}; },
    get options() { return this.children.filter((child) => child.type === "option"); },
  };
}

const renderer = createRenderer({
  createElement: (type) => node(type),
  createText: (text) => node("#text", text),
  createComment: (text) => node("#comment", text),
  setText: (el, text) => { el.text = text; },
  setElementText: (el, text) => { el.text = text; el.children = []; },
  patchProp: (el, key, _old, value) => { el.props[key] = value; if (key === "value") el.value = value; },
  parentNode: (el) => el.parent,
  nextSibling: (el) => el.parent?.children[el.parent.children.indexOf(el) + 1] ?? null,
  remove(el) {
    if (el.parent) el.parent.children.splice(el.parent.children.indexOf(el), 1);
    el.parent = null;
  },
  insert(el, parent, anchor) {
    if (el.parent) el.parent.children.splice(el.parent.children.indexOf(el), 1);
    const index = anchor ? parent.children.indexOf(anchor) : -1;
    parent.children.splice(index < 0 ? parent.children.length : index, 0, el);
    el.parent = parent;
  },
});

export function mount(component, props) {
  const root = node("root");
  const app = renderer.createApp(component, props);
  app.mount(root);
  let mounted = true;
  return { root, app, unmount: () => { if (mounted) app.unmount(); mounted = false; } };
}

export function findNodes(root, predicate) {
  const found = [];
  function walk(el) {
    if (predicate(el)) found.push(el);
    for (const child of el.children) walk(child);
  }
  walk(root);
  return found;
}

export function textContent(el) {
  return el.text + el.children.map(textContent).join("");
}
