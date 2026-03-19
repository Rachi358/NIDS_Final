# NIDS Dashboard — Full Frontend Enhancement

Add 12 new features to the NIDS dashboard: sidebar navigation, monitoring controls, alert filtering/search, alert detail modal, real-time timeline chart, threat gauge, top attackers leaderboard, CSV export, dark/light theme toggle, sound/desktop notifications, geo-IP map, and network topology graph.

## Proposed Changes

### Backend — [dashboard.py](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/dashboard.py)

#### [MODIFY] [dashboard.py](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/dashboard.py)

Add new API endpoints to power the new frontend features:

- **`POST /api/control`** — accepts `{"action": "start"|"stop"|"pause"|"clear"}` to control monitoring state and clear alerts
- **`GET /api/top-attackers`** — returns top 10 source IPs ranked by alert count
- **`GET /api/timeline`** — returns time-bucketed alert counts (last 5 minutes in 30s buckets)
- **`GET /api/alerts/export`** — returns all alerts as a CSV download
- Add a `monitoring_state` dict to track whether the IDS is running/paused/stopped

---

### Backend — [alert_system.py](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/alert_system.py)

#### [MODIFY] [alert_system.py](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/alert_system.py)

- Add `clear_alerts()` method to reset alerts list and counter
- Add `get_top_attackers(limit)` method
- Add `get_timeline_data(bucket_seconds, window_seconds)` method

---

### Frontend — [dashboard.html](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/templates/dashboard.html)

#### [MODIFY] [dashboard.html](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/templates/dashboard.html)

Complete rewrite of the single-page dashboard with all 12 features:

1. **Sidebar** — Collapsible left nav with icon links (Dashboard, Alerts, Analytics, Settings sections that scroll to corresponding panels)
2. **Controls Bar** — Start ▶ / Stop ⏹ / Pause ⏸ / Clear 🗑 buttons with status indicator; calls `POST /api/control`
3. **Alert Filtering** — Severity dropdown, attack type dropdown, IP search input, and date range filter above the alerts table; filters client-side
4. **Alert Detail Modal** — Click any table row → overlay modal showing all alert fields, detection method, and protocol details
5. **Real-Time Timeline** — Chart.js line/area chart showing alerts-per-bucket over the last 5 minutes
6. **Threat Gauge** — SVG arc gauge showing current threat level (Safe/Warning/Critical) based on alert rate & severity
7. **Top Attackers** — Ranked list of IPs with horizontal bars showing relative alert counts
8. **CSV Export** — Button that hits `/api/alerts/export` and triggers a file download
9. **Theme Toggle** — 🌙/☀️ button in header; toggles CSS custom property values and saves preference to localStorage
10. **Sound & Desktop Notifications** — Plays an alert tone and shows a `Notification` popup when high-severity alerts arrive
11. **Geo-IP Map** — Leaflet.js map with markers at approximate IP locations using a free GeoIP API (ip-api.com); updated periodically
12. **Network Topology** — vis.js network graph showing source → destination connections, attack edges highlighted red

**External CDN libraries used:**
- Chart.js (already present)
- Leaflet.js CSS + JS
- vis-network.js (vis.js network module)

All code lives in [dashboard.html](file:///c:/Users/asus/OneDrive/Desktop/NIDS/nids_project_copy/app/templates/dashboard.html) (single-file approach, consistent with the current architecture).

## Verification Plan

### Browser Testing
1. Run `python run.py` from `c:\Users\asus\OneDrive\Desktop\NIDS\nids_project_copy`
2. Open `http://localhost:5000` in the browser
3. Verify each feature visually:
   - Sidebar renders with icons, collapses/expands
   - Controls bar shows Start/Stop/Pause/Clear buttons, status indicator updates
   - Alert table shows filtered data when filters are changed
   - Clicking alert row opens detail modal
   - Timeline chart renders with time axis
   - Gauge shows threat level
   - Top attackers panel shows IP list with bars
   - CSV export triggers download
   - Theme toggle switches between dark and light themes
   - Geo-IP map renders a world map
   - Network topology graph renders node connections
4. Run `simulate_attacks.py` to generate test alerts and verify all features update in real-time
