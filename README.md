# Sentinel-Map Enterprise — Live Honeypot & Threat Behavior Platform

An enterprise-grade, **100% real-telemetry** (zero synthetic data) cybersecurity platform combining a **white-themed Next.js + Three.js 3D Global Threat Map**, a **Python FastAPI Behavioral Malware & DoS Detection Engine** with **SQLite forensic persistence**, a **Docker Honeypot Stack (Cowrie, CandyJar, T-Pot)**, and **Terraform Multi-Region Ephemeral Azure Attack Runners**.

---

## Architecture Highlights
- **Zero Synthetic Data**: Every arc, alert, KPI metric, and forensic record comes strictly from live sensor ingestion (`POST /api/ingest`, `POST /api/ingest/batch`, Cowrie, CandyJar, T-Pot, or Terraform Azure runners).
- **Enterprise White-Themed UI (Next.js 15 + Three.js)**:
  - High-contrast light/white SOC dashboard designed for executive & exhibition displays.
  - Offline-capable Three.js 3D globe with architectural landmasses, emerald honeypot target beacon, animated 3D Bezier attack arcs, and clickable 3D-projected Azure server callouts (e.g., `Azure East US • Performing CURL Requests`).
  - Live search & severity filtering, Forensic Node Inspector modal (Azure VM metadata, GeoIP, ASN, captured Cowrie shell commands, User-Agent, MITRE ATT&CK), and one-click **CSV / JSON Forensic Export**.
- **Robust FastAPI + SQLite Backend (`backend/`)**:
  - WAL-mode SQLite persistence (`storage.py`) with indexed querying and live aggregation.
  - Behavioral detection engine (`detector.py`) classifying **Malware Droppers**, **Siege / HTTP DoS Floods**, **Automated Curl Probes**, **Web Exploits (SQLi / Path Traversal / Log4Shell)**, **Cowrie SSH Brute-Force**, and **Port Scans** with **MITRE ATT&CK** mappings.
  - Optional `X-API-Key` authentication (`SENTINEL_API_KEY`) for hardened sensor ingestion.
- **Honeypot Stack (`honeypot/`)**:
  - Docker Compose stack for **Cowrie** (SSH/Telnet), **CandyJar** (HTTP/API decoy), and real-time **Cowrie JSON Log Forwarder**, plus a **T-Pot CE** integration guide (`honeypot/tpot-integration.md`).
- **Terraform Multi-Region Azure Runners (`terraform/`)**:
  - Ephemeral Ubuntu VMs across `eastus`, `westeurope`, `centralindia`, and `japaneast` running authorized, auto-expiring `curl` and `siege` traffic strictly against your own honeypot IP (`honeypot_target_ip`).

---

## Quick Start (Local Live Stack)

### 1. Install Dependencies
**Backend:**
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
```

**Frontend:**
```powershell
cd frontend
npm install
```

### 2. Launch Backend + CandyJar Honeypot + Enterprise UI
```powershell
.\start-sentinel.ps1
```
- **Enterprise Dashboard**: `http://localhost:3000`
- **Telemetry API Docs**: `http://localhost:8000/docs`
- **Live CandyJar HTTP Honeypot**: `http://localhost:8080`

### 3. Verify Live Ingestion with Real Traffic
Send a real `curl` request to CandyJar (port `8080`) and watch it appear live on the 3D globe and forensic feed:
```powershell
curl -H "X-Azure-Region: eastus" -H "X-Runner-VM: tf-runner-azure-eastus" http://localhost:8080/api/v1/auth/login
```

---

## Deploying Full Docker Honeypots (Cowrie + CandyJar)
```bash
cd honeypot
docker compose up -d --build
```

## Deploying Ephemeral Multi-Region Azure Runners (Terraform)
> **Authorized Use Only**: Only target **your own** honeypot IP (`honeypot_target_ip`). Never aim `curl` or `siege` runners at third-party systems.

```bash
cd terraform
cp terraform.tfvars.example terraform.tfvars
# Set subscription_id, honeypot_target_ip, and ssh_public_key in terraform.tfvars
terraform init
terraform apply
```
Tear down all temporary Azure VMs cleanly after your session:
```bash
terraform destroy -auto-approve
```
