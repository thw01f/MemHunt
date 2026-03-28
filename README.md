# MemHunt

**Advanced Memory Forensics & Threat Hunting Platform**

MemHunt is a full-stack DFIR platform for analyzing physical memory dumps from Windows, Linux, and macOS systems. It combines Volatility3 for extraction, Neo4j for graph-based process relationship storage, LightGBM/heuristic AI for threat scoring, and a real-time React dashboard for investigation.

---

## Features

### Memory Analysis
- **Multi-OS support** — Windows, Linux (LiME), macOS dumps
- **Volatility3 pipeline** — pslist, pstree, cmdline, netscan, malfind, dlllist, bash history, library list, SSDT/IDT/syscall hook detection, af_info hooks
- **OS auto-detection** — extension-first (.lime → Linux), then windows.info.Info, then banners.Banners
- **Hidden process detection** — compares pslist vs psscan, flags rootkit-hidden PIDs
- **RWX segment analysis** — counts executable-writable memory regions per process
- **Shannon entropy scoring** — detects packed/encrypted carved segments
- **Binary carving** — malfind dumps injected segments for deep analysis
- **CAPA ATT&CK mapping** — maps carved binaries to MITRE ATT&CK techniques
- **FLOSS string extraction** — decoded, stack, and tight strings from binaries

### AI / Threat Scoring
- **Lucy AI Engine** — LightGBM tabular model (or heuristic fallback if no weights)
- **Feature set** — threads, handles, RWX segments, network presence, injection flags, CAPA hit count, parent suspiciousness
- **Train locally** — synthetic training via `/api/v1/models/train` endpoint
- **Model sync** — fetch pre-trained weights from foundation repository

### Graph & Visualization
- **Neo4j graph** — Process → SPAWNED → Process, Process → CONNECTED_TO → RemoteIP
- **Topology Graph** — force-directed 2D graph with threat coloring, blast radius mode, node search/filter
- **Process Tree view** — collapsible indented tree as alternative to force graph
- **MITRE ATT&CK Matrix** — technique coverage heatmap from CAPA hits
- **Super-Timeline** — chronological process and network event timeline
- **VAD Heatmap** — memory protection map (RWX, RW, RO blocks per process)

### Threat Intelligence
- **GeoIP** — free ipapi.co lookup (no key required) for remote IPs
- **VirusTotal** — IP and file hash lookups (optional, requires `VT_API_KEY`)
- **AbuseIPDB** — IP reputation scoring (optional, requires `ABUSEIPDB_API_KEY`)
- Works fully without any API keys — enrichment degrades gracefully

### Investigation Tools
- **Analyst annotations** — add notes and tags (FP / CONFIRMED / INVESTIGATING) to any process node
- **YARA scanner** — write and execute YARA rules against carved memory segments
- **Hex viewer** — synthetic hex dump from process metadata and FLOSS strings
- **Dump diff** — compare two analysis runs: new processes, disappeared processes, score changes
- **STIX 2.1 export** — export malicious indicators as STIX bundle
- **STIX 2.1 import** — import IOCs from external STIX bundles into the graph
- **PDF report** — full forensic report with executive summary, malicious process table, network IOCs
- **CSV IOC export** — all indicators as a flat CSV

### Reporting & Alerting
- **Webhook notifications** — POST to any URL (Slack, Teams, Discord) on MALICIOUS verdict
- **Case history** — browse and restore past analysis results from Neo4j + case files
- **Audit trail** — timestamped log of all analyst actions (login, annotate, wipe, export)

### Authentication & Access Control
- **JWT authentication** — 8-hour tokens, configurable via env vars
- **RBAC** — three roles: `admin` (full access), `analyst` (analysis + annotate), `viewer` (read-only)

### Real-time
- **WebSocket logs** — live extraction progress streamed to the terminal panel
- **Celery async pipeline** — long-running analyses don't block the UI

---

## Stack

| Layer | Technology |
|-------|-----------|
| Frontend | React 18, Vite, Tailwind CSS, react-force-graph-2d |
| Backend | FastAPI, Python 3.11 |
| Task Queue | Celery + Redis |
| Graph DB | Neo4j |
| Memory Analysis | Volatility3 v2.27 |
| AI/ML | LightGBM, scikit-learn |
| Binary Analysis | FLARE-CAPA, FLARE-FLOSS |
| Pattern Matching | YARA |

---

## Quick Start

### Prerequisites
- Docker + Docker Compose
- 8GB+ RAM (Volatility analysis is memory-intensive)
- Memory dump file (`.lime`, `.raw`, `.vmem`, `.dmp`)

### 1. Clone
```bash
git clone https://github.com/thw01f/MemHunt.git
cd MemHunt
```

### 2. Configure (optional)
Edit `docker-compose.yml` to set API keys and credentials:
```yaml
environment:
  - ADMIN_PASSWORD=your_strong_password
  - JWT_SECRET_KEY=your_random_secret
  - VT_API_KEY=                    # optional — VirusTotal
  - ABUSEIPDB_API_KEY=              # optional — AbuseIPDB
```
GeoIP enrichment works without any API keys.

### 3. Build & Start
```bash
docker compose build
docker compose up -d
```

### 4. Access
- **UI**: http://localhost:3000
- **API**: http://localhost:8000
- **API Docs**: http://localhost:8000/docs
- **Neo4j Browser**: http://localhost:7474

Default credentials: `admin` / `memhunt_admin`

---

## Linux LiME Dumps

For Linux memory dumps (`.lime` format), you need an ISF (Intermediate Symbol File) matching your exact kernel version.

### Generate ISF with dwarf2json
```bash
# On the target system (requires debug kernel package)
apt install linux-image-$(uname -r)-dbg
dwarf2json linux --elf /usr/lib/debug/boot/vmlinux-$(uname -r) \
  > symbols/linux/$(uname -r).json
```

Place the `.json` file in `./symbols/linux/` — it is bind-mounted into the container at `/app/symbols/linux/`.

### Acquire memory with LiME
```bash
# Build LiME module on target
git clone https://github.com/504ensicsLabs/LiME.git
cd LiME/src && make
sudo insmod lime-$(uname -r).ko "path=/tmp/memory.lime format=lime"
```

---

## Analysis Workflow

1. **Login** at http://localhost:3000 with your credentials
2. **Upload** a memory dump using the left sidebar
3. **Select plugins** — Process Triage, Network Hunt, Injection & Stealth
4. Click **Execute Omni-Extraction** — analysis runs in background (Celery)
5. Watch **live logs** in the terminal panel
6. When complete, the **Topology Graph** populates with process nodes
7. Click any node to see AI verdict, CAPA hits, FLOSS strings, bash history
8. Switch to **ATT&CK Matrix** tab for technique coverage
9. Click network nodes for **GeoIP + Threat Intel** enrichment
10. Add **analyst annotations** to nodes (right panel)
11. Export **PDF report** or **STIX bundle** from Case History

---

## Seed Demo Data

To populate the graph with demo data without running a real analysis:
```bash
docker exec memhunt-backend-1 python seed_db.py
```
This creates a mock attack chain: `explorer.exe → svchost.exe → unknown_payload.exe → C2 185.15.5.5:4444`

---

## Training the AI Model

To train LightGBM on synthetic data:
1. Click **Train Local Model** in the left sidebar
2. Or POST to `/api/v1/models/train` (JWT required)

To use pre-trained weights:
```bash
# Place lgbm.pkl in ai_models/
cp your_model.pkl ./ai_models/lgbm.pkl
```

---

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `ADMIN_PASSWORD` | `memhunt_admin` | Admin user password |
| `ANALYST_PASSWORD` | `analyst_pass` | Analyst role password |
| `VIEWER_PASSWORD` | `viewer_pass` | Viewer role password |
| `JWT_SECRET_KEY` | `memhunt_dev_secret...` | JWT signing secret — **change in production** |
| `JWT_EXPIRE_MINUTES` | `480` | Token lifetime (8 hours) |
| `NEO4J_PASSWORD` | `memhunt_admin` | Neo4j database password |
| `VT_API_KEY` | `` | VirusTotal API key (optional) |
| `ABUSEIPDB_API_KEY` | `` | AbuseIPDB API key (optional) |

---

## Directory Structure

```
MemHunt/
├── backend/
│   ├── main.py              # FastAPI app + all endpoints
│   ├── core/
│   │   ├── tasks.py         # Celery analysis pipeline
│   │   ├── db.py            # Neo4j operations
│   │   ├── auth.py          # JWT + RBAC
│   │   ├── enrichment.py    # VT / AbuseIPDB / GeoIP
│   │   ├── report.py        # PDF + CSV generation
│   │   ├── audit.py         # Audit trail
│   │   ├── ai_engine.py     # LightGBM scoring
│   │   ├── workspace.py     # Workspace path management
│   │   └── session.py       # Session persistence
│   ├── train_lgbm.py        # Synthetic model training
│   └── seed_db.py           # Demo data seeder
├── frontend/
│   └── src/
│       └── App.jsx          # React UI (single component)
├── memory_dumps/            # Upload target (bind-mounted)
├── symbols/                 # Volatility ISF files
│   └── linux/               # Linux ISF files go here
├── cases/                   # Case JSON files (bind-mounted)
├── ai_models/               # Model weights (bind-mounted)
└── docker-compose.yml
```

---

## API Reference

Full interactive docs at http://localhost:8000/docs

Key endpoints:

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/login` | Get JWT token |
| POST | `/api/v1/ingest` | Upload and analyze memory dump |
| GET | `/api/v1/task/{id}` | Poll analysis progress |
| GET | `/api/v1/graph/{dump_id}` | Get process graph |
| GET | `/api/v1/attack/{dump_id}` | MITRE ATT&CK matrix |
| GET | `/api/v1/hidden/{dump_id}` | Hidden processes |
| GET | `/api/v1/enrich/ip/{ip}` | IP threat intel |
| GET | `/api/v1/geoip/{ip}` | Free GeoIP lookup |
| POST | `/api/v1/annotate/{dump_id}/{pid}` | Save analyst note |
| GET | `/api/v1/report/{dump_id}` | Download PDF report |
| GET | `/api/v1/report/{dump_id}/csv` | Download CSV IOCs |
| GET | `/api/v1/diff/{id1}/{id2}` | Compare two dumps |
| GET | `/api/v1/export/{dump_id}` | Export STIX bundle |
| POST | `/api/v1/import/stix` | Import STIX bundle |
| GET | `/api/v1/audit` | Audit trail |
| POST | `/api/v1/settings/webhook` | Configure webhook |

---

## Built by w01f
