export interface RefreshClock {
  setTimeout(callback: () => void, delayMs: number): number;
  clearTimeout(timer: number): void;
}

/**
 * Coalesce live invalidations without moving the first refresh's deadline.
 * There is at most one active refresh and one pending refresh, even when the
 * event stream is faster than the API. Manual flushes use the same queue.
 */
export function createCoalescedRefresh(
  refresh: () => Promise<void>,
  delayMs: number,
  onError: (error: unknown) => void,
  clock: RefreshClock = {
    setTimeout: (callback, delay) => window.setTimeout(callback, delay),
    clearTimeout: (timer) => window.clearTimeout(timer),
  }
) {
  let timer: number | undefined;
  let running = false;
  let pending = false;
  let immediate = false;
  let disposed = false;
  let waiters: (() => void)[] = [];

  function clearTimer() {
    if (timer !== undefined) clock.clearTimeout(timer);
    timer = undefined;
  }

  function arm() {
    if (disposed || running || !pending || timer !== undefined) return;
    timer = clock.setTimeout(() => {
      timer = undefined;
      void run();
    }, delayMs);
  }

  async function run() {
    if (disposed || running || !pending) return;
    clearTimer();
    pending = false;
    immediate = false;
    running = true;
    const completed = waiters;
    waiters = [];
    try {
      await refresh();
    } catch (error) {
      if (!disposed) onError(error);
    } finally {
      running = false;
      for (const resolve of completed) resolve();
      if (!disposed && pending) {
        if (immediate) void run();
        else arm();
      }
    }
  }

  function cancel() {
    clearTimer();
    pending = false;
    immediate = false;
    for (const resolve of waiters) resolve();
    waiters = [];
  }

  return {
    schedule() {
      if (disposed) return;
      pending = true;
      arm();
    },
    /** Resolve after the requested refresh, or cancellation/disposal. */
    flush(): Promise<void> {
      if (disposed) return Promise.resolve();
      pending = true;
      immediate = true;
      clearTimer();
      const completion = new Promise<void>((resolve) => waiters.push(resolve));
      void run();
      return completion;
    },
    // An in-flight fetch cannot be cancelled here. Callers still guard response
    // application against changed project/filter intent and unmount.
    cancel,
    dispose() {
      disposed = true;
      cancel();
    },
  };
}
