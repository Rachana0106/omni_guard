# OMNI-GUARD Browser Security Shield (Chrome MV3 Extension)

## Unpacked Installation (Chrome / Edge)
1. Open `chrome://extensions` in Chrome.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the `chrome-extension/` directory in this repository.
4. Open OMNI-GUARD Threat Center (`/threats`), click **Pair Chrome Extension** to generate a revocable pairing token, and paste it into the extension popup.

## Permissions Justification
- `downloads`: Detects browser download initiation and completion/interruption to report metadata to OMNI-GUARD.
- `webNavigation`: Evaluates top-level HTTP/HTTPS navigation targets against OMNI-GUARD threat intelligence.
- `notifications`: Alerts the user when a high-risk URL or download is flagged.
- `storage`: Stores the revocable pairing token, backend URL, and recent local check summaries.
- `alarms`: Supports periodic health/heartbeat checks without keeping a persistent background page open.

No browsing history is stored unnecessarily, and form inputs, passwords, and cookies are never read.
