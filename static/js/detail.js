/**
 * PacketPal — Detail panel for expanded packet explanations.
 */
const DetailPanel = (() => {
  let currentPacket = null;

  function init() {
    document.getElementById("btn-close-detail").addEventListener("click", hide);

    // Hex toggle
    document.getElementById("detail-hex-toggle").addEventListener("click", () => {
      const hex = document.getElementById("detail-hex");
      const arrow = document.querySelector("#detail-hex-toggle .collapse-arrow");
      hex.classList.toggle("hidden");
      arrow.textContent = hex.classList.contains("hidden") ? "\u25B6" : "\u25BC";
    });
  }

  function show(pkt) {
    currentPacket = pkt;
    const panel = document.getElementById("detail-panel");
    panel.classList.remove("hidden");

    // Title
    document.getElementById("detail-title").innerHTML =
      `<span class="proto-badge" style="background: ${pkt.protocol_color}">${pkt.protocol}</span> ` +
      `Packet #${pkt.index}`;

    // Summary
    document.getElementById("detail-summary").textContent = pkt.summary;

    // Explanation (with paragraphs)
    const detailEl = document.getElementById("detail-explanation");
    detailEl.innerHTML = pkt.detail.split("\n\n").map(p =>
      `<p>${escapeHtml(p)}</p>`
    ).join("");

    // Technical details
    const techEl = document.getElementById("detail-technical");
    techEl.innerHTML = renderTechnical(pkt);

    // Hex dump
    const hexEl = document.getElementById("detail-hex");
    hexEl.textContent = formatHex(pkt.raw_hex);
    hexEl.classList.add("hidden");
    document.querySelector("#detail-hex-toggle .collapse-arrow").textContent = "\u25B6";
  }

  function hide() {
    document.getElementById("detail-panel").classList.add("hidden");
    currentPacket = null;
    document.querySelectorAll(".packet-row.selected").forEach(r => r.classList.remove("selected"));
  }

  function renderTechnical(pkt) {
    let html = '<div class="tech-grid">';

    // Basic info
    html += techRow("Source", `${pkt.src_label} <span class="tech-ip">(${pkt.src})</span>`);
    html += techRow("Destination", `${pkt.dst_label} <span class="tech-ip">(${pkt.dst})</span>`);
    html += techRow("Protocol", `<span class="proto-badge" style="background:${pkt.protocol_color}">${pkt.protocol}</span>`);
    html += techRow("Size", `${pkt.length} bytes`);
    html += techRow("Time", `${pkt.time.toFixed(6)}s`);

    // Protocol-specific fields
    if (pkt.technical) {
      for (const [key, value] of Object.entries(pkt.technical)) {
        if (key === "type") continue; // Already shown as protocol
        const label = key.replace(/_/g, " ").replace(/\b\w/g, c => c.toUpperCase());
        let display = value;
        if (Array.isArray(value)) {
          display = value.join(", ") || "(none)";
        } else if (typeof value === "object") {
          display = JSON.stringify(value);
        }
        html += techRow(label, String(display));
      }
    }

    html += "</div>";
    return html;
  }

  function techRow(label, value) {
    return `<div class="tech-row"><span class="tech-label">${label}</span><span class="tech-value">${value}</span></div>`;
  }

  function formatHex(hexStr) {
    if (!hexStr) return "(no data)";
    let result = "";
    for (let i = 0; i < hexStr.length; i += 32) {
      const chunk = hexStr.slice(i, i + 32);
      const offset = (i / 2).toString(16).padStart(4, "0");
      const bytes = chunk.match(/.{1,2}/g)?.join(" ") || "";
      const ascii = chunk.match(/.{1,2}/g)?.map(h => {
        const c = parseInt(h, 16);
        return c >= 32 && c <= 126 ? String.fromCharCode(c) : ".";
      }).join("") || "";
      result += `${offset}  ${bytes.padEnd(48)}  ${ascii}\n`;
    }
    return result.trimEnd();
  }

  function escapeHtml(s) {
    const div = document.createElement("div");
    div.textContent = s;
    return div.innerHTML;
  }

  // Init on DOM ready
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }

  return { show, hide };
})();
