const DEFAULT_BACKEND = "http://127.0.0.1:8000";

async function getConfig() {
  return chrome.storage.local.get([
    "backendUrl",
    "pairingToken",
    "deviceId",
    "monitoringEnabled",
    "recentDetections",
    "lastScanAt",
  ]);
}

async function reportBrowserEvent(payload) {
  const cfg = await getConfig();
  if (cfg.monitoringEnabled === false || !cfg.pairingToken) {
    return null;
  }
  const backendUrl = (cfg.backendUrl || DEFAULT_BACKEND).replace(/\/+$/, "");
  try {
    const res = await fetch(`${backendUrl}/api/extension/events`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Extension-Token": cfg.pairingToken,
      },
      body: JSON.stringify({
        device_id: cfg.deviceId || "chrome-ext",
        ...payload,
      }),
    });
    if (!res.ok) return null;
    const data = await res.json();
    const prev = cfg.recentDetections || [];
    const entry = {
      id: data.event_id || Date.now(),
      target: payload.target,
      event_type: payload.event_type,
      risk_score: data.risk_score ?? 0,
      verdict: data.verdict || "CHECKED",
      timestamp: new Date().toISOString(),
    };
    await chrome.storage.local.set({
      recentDetections: [entry, ...prev].slice(0, 15),
      lastScanAt: entry.timestamp,
    });

    if ((data.risk_score || 0) >= 60) {
      chrome.notifications.create({
        type: "basic",
        iconUrl: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",
        title: "OMNI-GUARD Browser Warning",
        message: `${entry.verdict}: ${payload.target} (Risk ${data.risk_score}/100)`,
        priority: 2,
      });
    }
    return data;
  } catch {
    return null;
  }
}

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  if (!details.url || !details.url.startsWith("http")) return;
  if (details.url.startsWith("http://localhost") || details.url.startsWith("http://127.0.0.1")) return;
  reportBrowserEvent({
    event_type: "browser_navigation",
    target: details.url,
    title: "Website Navigation Check",
  });
});

chrome.downloads.onCreated.addListener((item) => {
  reportBrowserEvent({
    event_type: "browser_download_created",
    target: item.finalUrl || item.url || item.filename || "download",
    file_name: item.filename || "",
    title: "Browser Download Initiated",
  });
});

chrome.downloads.onChanged.addListener((delta) => {
  if (delta.state && (delta.state.current === "complete" || delta.state.current === "interrupted")) {
    reportBrowserEvent({
      event_type: delta.state.current === "complete" ? "browser_download_completed" : "browser_download_interrupted",
      target: `download:${delta.id}`,
      title: `Browser Download ${delta.state.current}`,
    });
  }
});
