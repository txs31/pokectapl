/**
 * PacketPal — Packet table rendering and filtering.
 */
const PacketTable = (() => {
  let allPackets = [];
  let filteredPackets = [];
  let selectedIndex = -1;
  let activeProto = "all";
  let searchText = "";

  const MAX_VISIBLE = 2000; // Limit DOM rows for performance

  function addPacket(pkt) {
    allPackets.push(pkt);
    if (matchesFilter(pkt)) {
      filteredPackets.push(pkt);
      appendRow(pkt);
    }
    updateCount();
    autoScroll();
  }

  function loadPackets(pkts) {
    clear();
    allPackets = pkts;
    applyFilter();
  }

  function clear() {
    allPackets = [];
    filteredPackets = [];
    selectedIndex = -1;
    document.getElementById("packet-tbody").innerHTML = "";
    document.getElementById("empty-state").classList.remove("hidden");
    document.getElementById("detail-panel").classList.add("hidden");
    updateCount();
  }

  function matchesFilter(pkt) {
    if (activeProto !== "all" && pkt.protocol !== activeProto) return false;
    if (searchText) {
      const hay = (
        pkt.summary + " " + pkt.src_label + " " + pkt.dst_label + " " +
        pkt.src + " " + pkt.dst + " " + pkt.protocol
      ).toLowerCase();
      if (!hay.includes(searchText)) return false;
    }
    return true;
  }

  function applyFilter() {
    filteredPackets = allPackets.filter(matchesFilter);
    renderTable();
    updateCount();
  }

  function renderTable() {
    const tbody = document.getElementById("packet-tbody");
    const empty = document.getElementById("empty-state");

    if (filteredPackets.length === 0) {
      tbody.innerHTML = "";
      empty.classList.remove("hidden");
      return;
    }
    empty.classList.add("hidden");

    // Only render last MAX_VISIBLE for performance
    const visible = filteredPackets.slice(-MAX_VISIBLE);
    const fragment = document.createDocumentFragment();

    for (const pkt of visible) {
      fragment.appendChild(createRow(pkt));
    }
    tbody.innerHTML = "";
    tbody.appendChild(fragment);
  }

  function appendRow(pkt) {
    const tbody = document.getElementById("packet-tbody");
    document.getElementById("empty-state").classList.add("hidden");

    // Trim if too many rows
    while (tbody.children.length >= MAX_VISIBLE) {
      tbody.removeChild(tbody.firstChild);
    }
    tbody.appendChild(createRow(pkt));
  }

  function createRow(pkt) {
    const tr = document.createElement("tr");
    tr.className = "packet-row";
    if (pkt.index === selectedIndex) tr.classList.add("selected");
    tr.dataset.index = pkt.index;
    tr.addEventListener("click", () => selectPacket(pkt));

    tr.innerHTML = `
      <td class="col-index">${pkt.index}</td>
      <td class="col-time">${pkt.time.toFixed(3)}s</td>
      <td class="col-flow">
        <span class="addr">${pkt.src_label}</span>
        <span class="arrow">&rarr;</span>
        <span class="addr">${pkt.dst_label}</span>
      </td>
      <td class="col-proto">
        <span class="proto-badge" style="background: ${pkt.protocol_color}">${pkt.protocol}</span>
      </td>
      <td class="col-len">${pkt.length}B</td>
      <td class="col-summary">${escapeHtml(pkt.summary)}</td>
    `;
    return tr;
  }

  function selectPacket(pkt) {
    selectedIndex = pkt.index;

    // Highlight row
    document.querySelectorAll(".packet-row.selected").forEach(r => r.classList.remove("selected"));
    const row = document.querySelector(`.packet-row[data-index="${pkt.index}"]`);
    if (row) row.classList.add("selected");

    // Show detail panel
    DetailPanel.show(pkt);
  }

  function setProtocolFilter(proto) {
    activeProto = proto;

    // Update button states
    document.querySelectorAll(".proto-btn").forEach(btn => {
      btn.classList.toggle("active", btn.dataset.proto === proto);
    });

    applyFilter();
  }

  function setSearchFilter(text) {
    searchText = text.toLowerCase();
    applyFilter();
  }

  function updateCount() {
    const el = document.getElementById("packet-count");
    const total = allPackets.length;
    const shown = filteredPackets.length;
    if (total === shown) {
      el.textContent = `${total} packet${total !== 1 ? "s" : ""}`;
    } else {
      el.textContent = `${shown} / ${total} packets`;
    }
  }

  function autoScroll() {
    const wrapper = document.getElementById("packet-table-wrapper");
    const isNearBottom = wrapper.scrollHeight - wrapper.scrollTop - wrapper.clientHeight < 100;
    if (isNearBottom) {
      requestAnimationFrame(() => {
        wrapper.scrollTop = wrapper.scrollHeight;
      });
    }
  }

  function escapeHtml(s) {
    const div = document.createElement("div");
    div.textContent = s;
    return div.innerHTML;
  }

  function getAll() { return allPackets; }
  function getFiltered() { return filteredPackets; }

  return {
    addPacket, loadPackets, clear, setProtocolFilter, setSearchFilter,
    getAll, getFiltered,
  };
})();
