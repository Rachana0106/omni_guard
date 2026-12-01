document.addEventListener("DOMContentLoaded", async () => {
  const connBadge = document.getElementById("connBadge");
  const toggleBtn = document.getElementById("toggleBtn");
  const lastScan = document.getElementById("lastScan");
  const tokenInput = document.getElementById("tokenInput");
  const backendInput = document.getElementById("backendInput");
  const pairBtn = document.getElementById("pairBtn");
  const recentList = document.getElementById("recentList");

  async function render() {
    const cfg = await chrome.storage.local.get([
      "backendUrl",
      "pairingToken",
      "monitoringEnabled",
      "recentDetections",
      "lastScanAt",
    ]);
    const paired = Boolean(cfg.pairingToken);
    connBadge.textContent = paired ? "Paired" : "Unpaired";
    connBadge.className = `badge ${paired ? "badge-on" : "badge-off"}`;

    const enabled = cfg.monitoringEnabled !== false;
    toggleBtn.textContent = enabled ? "Enabled" : "Paused";
    lastScan.textContent = cfg.lastScanAt ? new Date(cfg.lastScanAt).toLocaleTimeString() : "Never";
    if (cfg.backendUrl) backendInput.value = cfg.backendUrl;

    recentList.innerHTML = "";
    const items = cfg.recentDetections || [];
    if (items.length === 0) {
      const li = document.createElement("li");
      li.textContent = "No browser events recorded yet.";
      recentList.appendChild(li);
    } else {
      items.slice(0, 5).forEach((item) => {
        const li = document.createElement("li");
        li.textContent = `[${item.verdict}] ${item.target} (${item.risk_score}/100)`;
        recentList.appendChild(li);
      });
    }
  }

  toggleBtn.addEventListener("click", async () => {
    const cfg = await chrome.storage.local.get(["monitoringEnabled"]);
    await chrome.storage.local.set({ monitoringEnabled: cfg.monitoringEnabled === false });
    render();
  });

  pairBtn.addEventListener("click", async () => {
    const token = tokenInput.value.trim();
    const backendUrl = backendInput.value.trim() || "http://127.0.0.1:8000";
    if (!token) return;
    await chrome.storage.local.set({
      pairingToken: token,
      backendUrl,
      monitoringEnabled: true,
    });
    tokenInput.value = "";
    render();
  });

  render();
});
