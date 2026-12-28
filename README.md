# Encrypted Digital Evidence Storage (EDES)

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/PorandlaRaghu/Encrypted-Digital-Evidence-Storage)
[![Live Demo](https://img.shields.io/badge/Live%20App-Vercel-000000?style=for-the-badge&logo=vercel)](https://encrypted-digital-evidence-storage-virid.vercel.app/)

- **Run Live inside GitHub (Codespaces):** [Open in GitHub Codespaces](https://codespaces.new/PorandlaRaghu/Encrypted-Digital-Evidence-Storage) (auto-installs dependencies and starts `python app.py` on port `5000`)
- **Live Public URL (auto-deployed from GitHub):** https://encrypted-digital-evidence-storage-virid.vercel.app/

A Flask-based digital evidence management web application using **AES-256-CBC encryption**, **SHA-256 integrity verification**, **LMDB** storage, role-based access control (**Admin** and **Operator**), and audit logging.

## Features

- **System Security Administrator**:
  - Register and log in securely
  - Upload and AES-256 encrypt digital evidence files
  - Grant or revoke operator access permissions (with optional time windows)
  - Review and approve/reject operator access requests
  - Verify evidence integrity via SHA-256 hashes
  - Monitor filterable audit logs and manage system settings/users
- **Authorized Evidence Operator**:
  - Register and log in securely
  - Submit evidence access requests with justification and urgency
  - View and download decrypted authorized evidence
  - Review personal activity history

## Run Locally

```bash
python -m venv venv
# Windows:
venv\Scripts\activate
# macOS/Linux:
source venv/bin/activate

pip install -r requirements.txt
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

## Live Execution from GitHub

Because this is a dynamic Python Flask application with an LMDB backend, **GitHub Pages** (static hosting only) cannot execute the Python server directly. You can run it live from this GitHub repository using:

1. **Render (recommended for live public URL)**:
   - Connect `https://github.com/PorandlaRaghu/Encrypted-Digital-Evidence-Storage` on [Render](https://render.com/) using the included `render.yaml` Blueprint.
   - Render builds with `pip install -r requirements.txt` and starts `gunicorn app:app`.
2. **GitHub Codespaces (run live inside GitHub)**:
   - Click **Code → Codespaces → Create codespace on main**.
   - Run `pip install -r requirements.txt && python app.py` and open the forwarded port `5000`.
3. **Railway / Fly.io / Heroku**:
   - Uses the included `Procfile` automatically.

> Note: `data/` and `uploads/` are ignored in Git because LMDB pre-allocates a large `data.mdb` file that exceeds GitHub's 100 MB single-file limit. The database is created automatically on first launch.

## Environment Variables

| Variable | Description | Default |
|---|---|---|
| `SESSION_SECRET` | Flask session secret key | `secure-evidence-system-key-2024` |
| `DB_PATH` | Path to LMDB database directory | `data/evidence_db` (`/tmp/evidence_db` on Vercel) |
| `LMDB_MAP_SIZE` | LMDB map size in bytes | `104857600` (100 MB) on cloud / `1073741824` (1 GB) local |
| `PORT` | Server port | `5000` |
| `FLASK_DEBUG` | Enable debug mode (`true`/`false`) | `false` |
