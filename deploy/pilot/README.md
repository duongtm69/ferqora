# FERQORA Private Pilot Deployment (`deploy/pilot/`)

Production-like private pilot deployment overlay extending `deploy/compose/docker-compose.yml`.

## Quick Start

```bash
# 1. Create mode-0600 pilot environment file (replace all REPLACE_WITH_* secrets)
cp deploy/pilot/pilot.env.example deploy/pilot/.env
chmod 600 deploy/pilot/.env

# 2. Run preflight validation
bash deploy/pilot/scripts/preflight.sh deploy/pilot/.env

# 3. Start the isolated 7-service private pilot stack
docker compose --env-file deploy/pilot/.env \
  -f deploy/compose/docker-compose.yml \
  -f deploy/pilot/docker-compose.pilot.yml \
  -p ferqora-pilot up -d --build --wait

# 4. Verify deployment health, private Postgres & ferqora doctor
bash deploy/pilot/scripts/verify-deployment.sh deploy/pilot/.env ferqora-pilot

# 5. Schedule automated verified backups (example: daily at 02:15 UTC)
bash deploy/pilot/scripts/scheduled-backup.sh deploy/pilot/.env /var/backups/ferqora-pilot ferqora-pilot
bash deploy/pilot/scripts/backup-check.sh /var/backups/ferqora-pilot 26
```

Full onboarding, DR, monitoring, incident response, and upgrade guides are in `docs/25`–`docs/30`.
