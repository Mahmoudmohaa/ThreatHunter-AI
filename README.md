# ThreatHunter AI

ThreatHunter AI is a beginner-friendly yet professional starter project for a **cyber threat monitoring and detection** web console. It demonstrates how to structure a Flask application with **blueprints**, **SQLite** via SQLAlchemy, **Flask-Login** sessions, and a **Bootstrap 5** dark “SOC” style interface.

**Current release: v3** — adds **educational passive monitoring** with [Scapy](https://scapy.net/): a background sniffer (operator-started), heuristic “suspicious pattern” detection, `/live-monitor` UI with auto-refresh, and automatic **ThreatLog** rows (category **Network (auto)**). Earlier v2 features (categories, filters, charts, CRUD) remain.

The focus is on clean separation of concerns: configuration, models, routes, **services**, utilities, templates, and static assets each live in predictable places. **scikit-learn** integration is still left for future work.

## Features

- **Operator authentication** — register, login, logout, password hashing (Werkzeug), and Flask-Login session handling.
- **Threat logging (v2+)** — title, narrative, validated source IP, severity (`low` / `medium` / `high` / `critical`), **category** (including **Network (auto)** for Scapy-generated rows), and UTC timestamp.
- **Dashboard analytics** — KPI cards, distinct suspicious IPs (high + critical), 24-hour activity, severity bars, and a threat table (respects filters).
- **Search & filters (v2)** — search titles (case-insensitive), filter by severity and category; KPIs and charts follow the same filtered slice.
- **Charts (v2)** — [Chart.js](https://www.chartjs.org/) doughnut (severity mix) and bar chart (7-day activity), styled for the dark theme.
- **Threat actions (v2)** — edit and delete with Bootstrap modals; filter state preserved via hidden `ret_*` fields on POST.
- **Live alerts (v2)** — client-side simulated SOC ticker on the main dashboard (demo only).
- **Live monitor (v3)** — `/live-monitor` shows recent **captured packet metadata** and **heuristic detections**; tables poll JSON every few seconds. Capture is **off until you click Start** (safer defaults).
- **Network heuristics (v3)** — simple rules: high packet rate from one source, ICMP bursts, connections to a small **sensitive-port** list, many distinct destination ports toward one host (scan-like pattern). Detections are **not** antivirus-grade; they exist for classroom discussion.
- **Polished UI** — responsive dark layout, cards, badges, tables, hover states, and flash messaging.
- **Sample intelligence** — harmless demo threat rows are seeded automatically the first time the database is created (v2 includes an extra sample row with categories).
- **Error handling** — friendly flash validation, HTTP 404/500 handlers, and defensive database commits.
- **SQLite upgrades (v2)** — lightweight `ALTER TABLE` when an older `database.db` is missing the `category` column (see below).

## Installation

1. **Clone or copy** this project folder to your machine.
2. **Create a virtual environment** (recommended):

   ```bash
   python -m venv venv
   ```

3. **Activate the environment**

   - Windows (PowerShell): `.\venv\Scripts\Activate.ps1`
   - macOS/Linux: `source venv/bin/activate`

4. **Install Python dependencies**

   ```bash
   pip install -r requirements.txt
   ```

## How to run

From the project root (the directory that contains `app.py`):

```bash
python app.py
```

Then open `http://127.0.0.1:5000` in your browser.

**First-time flow**

1. Register a new operator account.
2. Sign in — you will land on `/dashboard` with demo threats (if the database was empty).
3. Add your own threat log via the form; metrics and the table update immediately.
4. (v3) Open **Live monitor** in the navbar, install capture drivers if needed (see below), then **Start capture** for educational loopback-focused monitoring.

You can also use the Flask CLI:

```bash
set FLASK_APP=app.py
flask run
```

(On PowerShell, `$env:FLASK_APP = "app.py"` then `flask run`.)

## Technologies used

| Layer    | Choice                                      |
| -------- | ------------------------------------------- |
| Web      | Flask 3, Jinja2 templates                   |
| Auth     | Flask-Login, Werkzeug password hashes       |
| ORM / DB | Flask-SQLAlchemy 3, SQLite (`database.db`)  |
| Capture  | Scapy 2.5+ (passive `sniff` only; no packet sending) |
| UI       | HTML, CSS, Bootstrap 5, Chart.js, vanilla JavaScript |

### Live monitoring: how it works (v3)

1. `services/network_monitor.py` runs Scapy `sniff()` on a **daemon thread** in short timeouts so Stop can take effect quickly.
2. Each IPv4 packet yields **metadata only** (source/destination, protocol, ports when present). Nothing is modified on the wire.
3. By default, `NETWORK_MONITOR_LOCAL_ONLY=1` keeps only traffic involving **127.0.0.0/8** (loopback) in buffers and heuristics — suitable for labs without capturing your LAN. Experts can override via environment variables (see `config.py`).
4. When a rule fires, an in-memory alert is recorded and (subject to cooldown) a **ThreatLog** row is inserted with category `network_anomaly`.

### Permissions and platform notes

| Platform | Typical requirements |
| -------- | --------------------- |
| **Windows** | Install **[Npcap](https://nmap.org/npcap/)** (with WinPcap API compatibility if prompted). Run the terminal **as Administrator** for many live-capture scenarios. Loopback capture on Windows can be limited; the local-only filter still keeps the scope narrow. |
| **Linux** | Often needs `CAP_NET_RAW` / run as root for arbitrary interfaces; loopback (`lo`) is usually easier for demos. |
| **macOS** | May require elevated permissions for some interfaces; test on `lo0` for local traffic. |

If Scapy cannot open an interface, the UI shows an error string from the worker thread — check drivers and permissions first.

### Educational disclaimer

This software is for **authorized lab and classroom use**. It performs **passive observation** and **defensive heuristics** only. It does **not** implement exploits, offensive tooling, or attacks. You are responsible for complying with laws and organizational policies; only monitor networks and systems you own or have **explicit permission** to observe. Tuning thresholds in `services/network_monitor.py` changes noise vs. sensitivity but does not replace professional IDS/NSM products.

### Optional environment variables (v3)

| Variable | Meaning |
| -------- | ------- |
| `NETWORK_MONITOR_LOCAL_ONLY` | `1` (default) loopback-focused policy; `0` disables the loopback filter (use only where legally and ethically appropriate). |
| `NETWORK_MONITOR_INTERFACE` | Interface name for Scapy, e.g. `lo` / `eth0` / `Ethernet`. |
| `NETWORK_MONITOR_BPF` | Optional Berkeley Packet Filter string passed to Scapy (empty = no BPF). |

## Folder structure

```text
ThreatHunter-AI/
├── app.py                 # Application factory + dev server entry
├── config.py              # Centralized configuration
├── requirements.txt       # Python dependencies
├── README.md              # You are here
├── database.db            # Created automatically on first boot (gitignored)
├── models/
│   ├── __init__.py        # Shared SQLAlchemy `db` instance
│   ├── user.py            # User model + password helpers
│   └── threat_log.py      # Threat intelligence model
├── routes/
│   ├── auth_routes.py     # Authentication blueprint
│   ├── dashboard_routes.py# Landing + dashboard blueprints
│   └── monitor_routes.py  # v3: /live-monitor UI + JSON feed
├── services/
│   └── network_monitor.py # v3: Scapy sniffer + heuristics + ThreatLog hook
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   └── live_monitor.html  # v3
├── static/
│   ├── css/style.css
│   ├── js/dashboard.js
│   ├── js/live_monitor.js # v3
│   └── images/
└── utils/
    ├── helpers.py         # Validation + demo seeding helpers
    └── db_migrate.py      # v2: idempotent SQLite column upgrades
```

> **Note:** `models/__init__.py` holds the shared `db` object so models avoid circular imports with `app.py` — a common Flask pattern.

## Database: v1 → v2 migration

Flask-SQLAlchemy’s `create_all()` **does not add new columns** to existing tables. For the v2 **`category`** field, the app runs `utils/db_migrate.upgrade_sqlite_schema()` on startup (SQLite only):

- If `threat_logs.category` is missing, it runs  
  `ALTER TABLE threat_logs ADD COLUMN category VARCHAR(40) NOT NULL DEFAULT 'malware'`.
- Existing rows then show as **Malware** until you edit them.

**If you prefer a clean slate** (wiping users and threats), stop the app, delete `database.db`, and start again — tables and seed data are recreated automatically.

For production beyond SQLite, use **Alembic** (or another migration tool) instead of the demo migrator.

## Configuration & security notes

- Change `SECRET_KEY` via the `SECRET_KEY` environment variable before any real deployment.
- SQLite is ideal for learning and demos; production should move to PostgreSQL/MySQL and enable HTTPS + CSRF protections (for example Flask-WTF).
- The demo seed data uses documentation-only IP ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) defined in [RFC 5737](https://datatracker.ietf.org/doc/html/rfc5737).



## 📸 Screenshots

### Landing Page
![Landing Page](screenshots/landing-page.png)

---

### Login Page
![Login](screenshots/login-page.png)

---

### Register Page
![Register](screenshots/register-page.png)

---

### Dashboard Overview
![Dashboard](screenshots/dashboard-top.png)

---

### Threat Activity Feed
![Activity](screenshots/dashboard-activity.png)

---

### Live Network Monitor
![Live Monitor](screenshots/live-monitor.png)




## Future improvements

- REST or GraphQL APIs for SIEM integrations.
- Background workers (Celery/RQ) for PCAP ingestion via **Scapy**.
- Anomaly scoring pipelines using **scikit-learn** or modern gradient-boosted models.
- Role-based access control, organization tenants, and audit trails.
- Full test suite (pytest), Docker image, and CI pipeline.

## License

Use and modify freely for learning and internal tooling. Add a license file if you redistribute publicly.
