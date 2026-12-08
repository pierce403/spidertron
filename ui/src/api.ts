import type { ActorKind, NodeEvent } from "./types";

declare global {
  interface Window {
    __TAURI_INTERNALS__?: {
      invoke: (cmd: string, args?: Record<string, unknown>) => Promise<unknown>;
    };
  }
}

export interface ConnectionSettings {
  apiUrl: string;
  token: string;
  actorName: string;
  actorKind: ActorKind;
  taskId: string;
}

const STORAGE_KEY = "spidertron_connection_v1";

export function loadConnectionSettings(): ConnectionSettings {
  const params = new URLSearchParams(window.location.search);
  let saved: Partial<ConnectionSettings> = {};
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) saved = JSON.parse(raw);
  } catch {
    // ignore storage errors
  }

  return {
    apiUrl: params.get("api") || saved.apiUrl || "http://127.0.0.1:8443",
    token: params.get("token") || saved.token || "",
    actorName: saved.actorName || "operator",
    actorKind: saved.actorKind || "human",
    taskId: saved.taskId || "",
  };
}

export function saveConnectionSettings(cfg: ConnectionSettings): void {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(cfg));
  } catch {
    // ignore storage errors
  }
}

/** The desktop's embedded node as `get_node_connection` reported it; null in a browser. */
export interface DesktopNodeConnection {
  apiUrl: string;
  proxyAddr: string;
}

let desktopConnection: DesktopNodeConnection | null = null;

export function desktopNodeConnection(): DesktopNodeConnection | null {
  return desktopConnection;
}

/**
 * When hosted inside the Tauri v2 desktop wrapper, query the embedded local node's
 * runtime API URL and generated session token via Tauri IPC automatically.
 */
export async function hydrateFromTauriIfAvailable(
  cfg: ConnectionSettings
): Promise<ConnectionSettings> {
  if (window.__TAURI_INTERNALS__?.invoke) {
    try {
      const info = (await window.__TAURI_INTERNALS__.invoke("get_node_connection")) as {
        api_url: string;
        proxy_addr?: string;
        token: string;
      };
      if (info?.api_url) {
        desktopConnection = { apiUrl: info.api_url, proxyAddr: info.proxy_addr ?? "" };
        return {
          ...cfg,
          apiUrl: info.api_url,
          token: info.token ?? "",
        };
      }
    } catch {
      // fall back to configured/default URL
    }
  }
  return cfg;
}

export function isTauriDesktop(): boolean {
  return Boolean(window.__TAURI_INTERNALS__?.invoke);
}

export async function triggerDesktopRestart(): Promise<void> {
  if (!window.__TAURI_INTERNALS__?.invoke) {
    throw new Error("Tauri desktop runtime is not available");
  }
  await window.__TAURI_INTERNALS__.invoke("restart_app");
}

/** Opens the desktop app's browser window, whose traffic goes through the local proxy. */
export async function openEmbeddedBrowser(url?: string): Promise<string> {
  if (!window.__TAURI_INTERNALS__?.invoke) {
    throw new Error("The embedded browser needs the Spidertron desktop app");
  }
  return (await window.__TAURI_INTERNALS__.invoke("open_browser", { url: url ?? null })) as string;
}

export class SpidertronClient {
  constructor(public settings: ConnectionSettings) {}

  private headers(extra?: Record<string, string>): Record<string, string> {
    const h: Record<string, string> = {
      "X-Spidertron-API-Version": "1",
      "X-Spidertron-Actor": this.settings.actorName || "operator",
      "X-Spidertron-Actor-Kind": this.settings.actorKind || "human",
      ...extra,
    };
    if (this.settings.token) {
      h["Authorization"] = `Bearer ${this.settings.token}`;
    }
    if (this.settings.taskId) {
      h["X-Spidertron-Task"] = this.settings.taskId;
    }
    return h;
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const base = this.settings.apiUrl.replace(/\/+$/, "");
    const headers = this.headers(body !== undefined ? { "Content-Type": "application/json" } : {});
    const res = await fetch(`${base}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    if (!res.ok) {
      let msg = `${res.status} ${res.statusText}`;
      try {
        const j = await res.json();
        if (j?.error) msg = j.error;
      } catch {
        // ignore
      }
      throw new Error(msg);
    }
    const ct = res.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      return (await res.json()) as T;
    }
    return (await res.text()) as unknown as T;
  }

  get<T>(path: string): Promise<T> {
    return this.request<T>("GET", path);
  }
  post<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("POST", path, body ?? {});
  }
  put<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PUT", path, body ?? {});
  }
  patch<T>(path: string, body?: unknown): Promise<T> {
    return this.request<T>("PATCH", path, body ?? {});
  }
  del<T>(path: string): Promise<T> {
    return this.request<T>("DELETE", path);
  }

  async downloadCaPem(): Promise<string> {
    return this.request<string>("GET", "/api/ca.pem");
  }

  connectEvents(onEvent: (ev: NodeEvent) => void, onState: (connected: boolean) => void): () => void {
    let closed = false;
    let ws: WebSocket | null = null;
    let timer: number | undefined;
    let lastSeq = 0;

    const open = () => {
      if (closed) return;
      const base = this.settings.apiUrl.replace(/\/+$/, "").replace(/^http/, "ws");
      const params = new URLSearchParams();
      if (this.settings.token) params.set("token", this.settings.token);
      if (lastSeq > 0) params.set("since", String(lastSeq));
      const qs = params.toString();
      ws = new WebSocket(`${base}/api/ws${qs ? `?${qs}` : ""}`);
      ws.onopen = () => onState(true);
      ws.onclose = () => {
        onState(false);
        if (!closed) {
          timer = window.setTimeout(open, 1500);
        }
      };
      ws.onerror = () => {
        ws?.close();
      };
      ws.onmessage = (msg) => {
        try {
          const parsed = JSON.parse(String(msg.data)) as NodeEvent;
          if (typeof parsed.seq === "number" && parsed.seq > lastSeq) {
            lastSeq = parsed.seq;
          }
          onEvent(parsed);
        } catch {
          // ignore malformed event
        }
      };
    };

    open();
    return () => {
      closed = true;
      if (timer) window.clearTimeout(timer);
      ws?.close();
    };
  }
}

export function base64ToBytes(b64: string): Uint8Array {
  if (!b64) return new Uint8Array(0);
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin);
}

export function base64ToHexPairs(b64: string): string {
  const bytes = base64ToBytes(b64);
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push(bytes[i].toString(16).padStart(2, "0"));
  }
  const lines: string[] = [];
  for (let i = 0; i < parts.length; i += 16) {
    lines.push(parts.slice(i, i + 16).join(" "));
  }
  return lines.join("\n");
}

export function hexPairsToBase64(hexText: string): string {
  const cleaned = hexText.replace(/\s+/g, "");
  if (cleaned.length % 2 !== 0) {
    throw new Error("Hex input must contain an even number of hex digits");
  }
  if (!/^[0-9a-fA-F]*$/.test(cleaned)) {
    throw new Error("Hex input contains non-hexadecimal characters");
  }
  const bytes = new Uint8Array(cleaned.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(cleaned.slice(i * 2, i * 2 + 2), 16);
  }
  return bytesToBase64(bytes);
}

export function hasNonUtf8OrNulBytes(b64: string): boolean {
  const bytes = base64ToBytes(b64);
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) return true;
  }
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return false;
  } catch {
    return true;
  }
}

export function base64ToHexdump(b64: string): string {
  if (!b64) return "(empty)";
  const bin = atob(b64);
  const lines: string[] = [];
  for (let i = 0; i < bin.length; i += 16) {
    const offset = i.toString(16).padStart(8, "0");
    let hexPart = "";
    let asciiPart = "";
    for (let j = 0; j < 16; j++) {
      if (j === 8) hexPart += " ";
      if (i + j < bin.length) {
        const code = bin.charCodeAt(i + j);
        hexPart += code.toString(16).padStart(2, "0") + " ";
        asciiPart += code >= 0x20 && code <= 0x7e ? bin[i + j] : ".";
      } else {
        hexPart += "   ";
      }
    }
    lines.push(`${offset}  ${hexPart} |${asciiPart}|`);
  }
  return lines.join("\n");
}

export function formatTime(ms: number): string {
  return new Date(ms).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
