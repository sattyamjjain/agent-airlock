// airlock graph: live over a WebSocket (/api/stream, 0.18.0); polls /api/snapshot every 5s
// while the stream is down, and tries the stream again every 5s.
(function () {
  const tbody = document.querySelector("#edges tbody");
  const status = document.querySelector("#status");
  let pollTimer = null;

  function render(snap, how) {
    tbody.innerHTML = "";
    for (const e of snap.edges) {
      const tr = document.createElement("tr");
      tr.classList.add(`edge-${e.verdict}`);
      const cells = [e.src, e.dst, e.verdict, e.count, e.last_envelope_id || ""];
      for (const c of cells) {
        const td = document.createElement("td");
        td.textContent = c;
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    status.textContent = `${snap.nodes.length} nodes, ${snap.edges.length} edges (${how}; built ${snap.generated_at})`;
  }

  async function tick() {
    try {
      const r = await fetch("/api/snapshot", { cache: "no-store" });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      render(await r.json(), "polling every 5s");
    } catch (err) {
      status.textContent = `Snapshot fetch failed: ${err}`;
    }
  }

  function startPolling() {
    if (pollTimer === null) {
      tick();
      pollTimer = setInterval(tick, 5000);
    }
  }

  function stopPolling() {
    if (pollTimer !== null) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function connect() {
    if (!("WebSocket" in window)) {
      startPolling();
      return;
    }
    const scheme = location.protocol === "https:" ? "wss:" : "ws:";
    let socket;
    try {
      socket = new WebSocket(`${scheme}//${location.host}/api/stream`);
    } catch (err) {
      startPolling();
      return;
    }
    socket.onopen = stopPolling;
    socket.onmessage = (event) => {
      try {
        render(JSON.parse(event.data), "live");
      } catch (err) {
        status.textContent = `Unreadable update: ${err}`;
      }
    };
    // A failed connect fires close too: poll until the stream is back.
    socket.onclose = () => {
      startPolling();
      setTimeout(connect, 5000);
    };
  }

  connect();
})();
