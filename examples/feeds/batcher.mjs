// A tiny bounded, batched queue for shipping XDefend events out of your app. No dependencies. Copy and adapt.
//
// Why batch: the guard's onEvent fires once per matching request, and an attack is many matches a second. Sending one
// HTTP request per event would turn that into an outbound flood and hammer your SIEM. Instead, onEvent only pushes onto
// this queue (microseconds), and the queue flushes on a timer or when it fills — one request carries many events.
//
// Why bounded: if the destination is down, the queue must not grow without limit. Past `maxQueue`, the OLDEST events
// are dropped (a dropped-count is reported), so your app's memory is safe while the alerts keep flowing when it recovers.

export function createBatcher({ send, maxBatch = 200, flushMs = 2000, maxQueue = 10_000, onDropped = () => {} }) {
  let queue = [];
  let timer = null;
  let dropped = 0;
  let inFlight = false;   // at most ONE send open at a time, so an attack never fans out into many open requests

  function schedule() {
    if (timer) return;
    timer = setTimeout(() => { timer = null; flush(); }, flushMs);
    if (typeof timer.unref === "function") timer.unref();  // never keep the process alive just for a flush
  }

  async function flush() {
    if (inFlight || !queue.length) { if (queue.length) schedule(); return; }
    inFlight = true;
    const batch = queue.splice(0, maxBatch);
    try {
      await send(batch);                 // YOUR app's network call lives in `send`
    } catch (e) {
      // fail open: a failed send must never throw into the caller. Re-queue (front) so the events are retried, within
      // the bound; drop the oldest if we are over the limit.
      queue = batch.concat(queue);
      trim();
      onDropped(0, e);
    } finally {
      inFlight = false;
    }
    if (queue.length) schedule();        // more waiting: keep draining (one send at a time)
  }

  function trim() {
    if (queue.length > maxQueue) { const n = queue.length - maxQueue; queue.splice(0, n); dropped += n; onDropped(n, null); }
  }

  return {
    /** call this from onEvent: cheap, never throws, never blocks the request */
    push(item) { queue.push(item); trim(); if (queue.length >= maxBatch) flush(); else schedule(); },
    /** flush everything now (graceful shutdown / tests) */
    flush,
    get size() { return queue.length; },
    get droppedTotal() { return dropped; },
  };
}
