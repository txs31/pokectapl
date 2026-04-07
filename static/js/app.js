/**
 * PacketPal — Main app controller.
 * Manages WebSocket connection, UI events, file uploads.
 */
const App = (() => {
  let socket = null;
  let capturing = false;

  function init() {
    // Connect SocketIO
    socket = io();

    socket.on("connect", () => {
      console.log("Connected to PacketPal server");
      loadInterfaces();
      // Auto-load sample if ?load=sample in URL
      if (new URLSearchParams(window.location.search).get("load") === "sample") {
        setTimeout(loadSample, 500);
      }
    });

    socket.on("packet", (pkt) => {
      PacketTable.addPacket(pkt);
    });

    socket.on("capture_status", (data) => {
      updateCaptureStatus(data.status, data.interface);
    });

    socket.on("capture_error", (data) => {
      updateCaptureStatus("error");
      if (data.error && data.error.includes("root")) {
        document.getElementById("permission-banner").classList.remove("hidden");
      }
      console.error("Capture error:", data.error);
    });

    // Button bindings
    document.getElementById("btn-start").addEventListener("click", startCapture);
    document.getElementById("btn-stop").addEventListener("click", stopCapture);
    document.getElementById("btn-upload").addEventListener("click", () => {
      document.getElementById("file-input").click();
    });
    document.getElementById("file-input").addEventListener("change", handleFileUpload);
    document.getElementById("btn-sample").addEventListener("click", loadSample);
    document.getElementById("btn-clear").addEventListener("click", () => PacketTable.clear());

    // Filter bindings
    document.getElementById("filter-input").addEventListener("input", (e) => {
      PacketTable.setSearchFilter(e.target.value);
    });

    document.querySelectorAll(".proto-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        PacketTable.setProtocolFilter(btn.dataset.proto);
      });
    });

    // Keyboard shortcut
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        DetailPanel.hide();
      }
      // Ctrl/Cmd+K to focus search
      if ((e.metaKey || e.ctrlKey) && e.key === "k") {
        e.preventDefault();
        document.getElementById("filter-input").focus();
      }
    });
  }

  async function loadInterfaces() {
    try {
      const resp = await fetch("/api/interfaces");
      const data = await resp.json();
      const select = document.getElementById("interface-select");
      select.innerHTML = '<option value="">Select interface...</option>';
      const wifi = data.wifi;
      for (const iface of data.interfaces) {
        const opt = document.createElement("option");
        opt.value = iface;
        opt.textContent = iface === wifi ? `${iface} (Wi-Fi)` : iface;
        // Auto-select the Wi-Fi interface
        if (iface === wifi) opt.selected = true;
        select.appendChild(opt);
      }
    } catch (e) {
      console.error("Failed to load interfaces:", e);
    }
  }

  function startCapture() {
    const iface = document.getElementById("interface-select").value;
    if (!iface) {
      document.getElementById("interface-select").focus();
      return;
    }
    PacketTable.clear();
    socket.emit("start_capture", { interface: iface });
    capturing = true;
  }

  function stopCapture() {
    socket.emit("stop_capture");
    capturing = false;
  }

  function updateCaptureStatus(status, iface) {
    const badge = document.getElementById("capture-status");
    const btnStart = document.getElementById("btn-start");
    const btnStop = document.getElementById("btn-stop");

    badge.className = "status-badge";

    switch (status) {
      case "running":
        badge.textContent = `Capturing on ${iface || "..."}`;
        badge.classList.add("status-running");
        btnStart.classList.add("hidden");
        btnStop.classList.remove("hidden");
        break;
      case "stopped":
        badge.textContent = "Stopped";
        badge.classList.add("status-idle");
        btnStart.classList.remove("hidden");
        btnStop.classList.add("hidden");
        capturing = false;
        break;
      case "paused":
        badge.textContent = "Paused";
        badge.classList.add("status-paused");
        break;
      case "error":
        badge.textContent = "Error";
        badge.classList.add("status-error");
        btnStart.classList.remove("hidden");
        btnStop.classList.add("hidden");
        capturing = false;
        break;
      default:
        badge.textContent = "Idle";
        badge.classList.add("status-idle");
    }
  }

  async function handleFileUpload(e) {
    const file = e.target.files[0];
    if (!file) return;

    const formData = new FormData();
    formData.append("file", file);

    updateCaptureStatus("loading");
    try {
      const resp = await fetch("/api/upload", { method: "POST", body: formData });
      const data = await resp.json();
      if (data.error) {
        alert("Error: " + data.error);
        updateCaptureStatus("stopped");
      } else {
        PacketTable.loadPackets(data.packets);
        updateCaptureStatus("stopped");
      }
    } catch (err) {
      alert("Upload failed: " + err.message);
      updateCaptureStatus("stopped");
    }

    // Reset file input
    e.target.value = "";
  }

  async function loadSample() {
    updateCaptureStatus("loading");
    try {
      const resp = await fetch("/api/sample");
      const data = await resp.json();
      if (data.error) {
        alert("Error: " + data.error);
      } else {
        PacketTable.loadPackets(data.packets);
      }
    } catch (err) {
      alert("Failed to load sample: " + err.message);
    }
    updateCaptureStatus("stopped");
  }

  // Init on DOM ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  return { startCapture, stopCapture };
})();
