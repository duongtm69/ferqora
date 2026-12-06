# Support & Community Help (`SUPPORT.md`)

Thank you for using and evaluating **FERQORA Self-Hosted Community Edition**!

## Where to Get Help

1. **Documentation First:**
   - Self-hosting, portable APK mirror bootstrap, Docker Compose, TLS, backups, restore, upgrade & rollback: [docs/38-self-hosted-community-edition-guide.md](docs/38-self-hosted-community-edition-guide.md)
   - Developer environment, Rust workspace, database migrations & worker runbook: [docs/13-developer-setup-and-operations.md](docs/13-developer-setup-and-operations.md)
   - OpenAPI 3.1 contract: [specs/openapi-v1.yaml](specs/openapi-v1.yaml)
2. **Questions & Self-Hosting Discussion:** Use **[GitHub Discussions](https://github.com/duongtm69/ferqora/discussions)** on this repository.
3. **Bug Reports & Feature Requests:** Open a **[GitHub Issue](https://github.com/duongtm69/ferqora/issues/new/choose)** with:
   - Exact FERQORA version / commit SHA
   - Host OS, CPU architecture (`x86_64` / `aarch64`), Rust/Node/Docker/PostgreSQL versions
   - Exact reproduction steps and sanitized logs (never include secrets, API keys, `.env` contents, or customer PII)
4. **Security Vulnerabilities:** Do **NOT** open a public issue or discussion. Follow [SECURITY.md](SECURITY.md).

## Support Scope & FAQ

- **Is there a paid SLA for Community Edition?** No. Community Edition is provided under the Apache-2.0 license on an "AS IS" basis with community best-effort support.
- **Who is Seller of Record for self-hosted stores?** Each merchant operating a self-hosted FERQORA instance is solely responsible as Seller of Record, including payment processor accounts (BYO Stripe / manual payments), tax/VAT/e-invoicing compliance, and privacy/data protection compliance.
- **Why does `docker compose build` fail without `APK_REPOSITORY_BASE`?** FERQORA intentionally rejects rolling upstream Alpine CDN fetches inside Dockerfiles to enforce reproducible, RSA-verified builds. Run `scripts/bootstrap_local_apk_mirror.py` (see [docs/38-self-hosted-community-edition-guide.md](docs/38-self-hosted-community-edition-guide.md)) or supply your own immutable HTTPS Alpine mirror.
- **Are pre-built public container images available?** Not yet. Pre-built signed GHCR images are planned for a future separately authorized release; build from source in the meantime.
