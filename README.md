# SACHET Backend

FastAPI modular monolith & Celery worker foundation aligned with the locked **Hybrid + Free/minimal-cost** architecture.

## Local Stack

```powershell
copy .env.example .env
docker compose up --build
```

Services:
- FastAPI API: `http://127.0.0.1:8000` (`/health`, `/ready`, `/api/v1/*`)
- PostgreSQL (`pgvector`): `127.0.0.1:5432`
- Redis: `127.0.0.1:6379`
- MinIO (S3-compatible): `127.0.0.1:9000` (console `9001`)
- Celery Worker: isolated background queue runner
