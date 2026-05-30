# GuardNet Deployment

GuardNet is ready for Flask hosting platforms such as Render, Railway, Fly.io, or Heroku-compatible hosts.

## Recommended: Render

1. Push the `GuardNet` folder to a GitHub repository.
2. Create a new Render **Web Service**.
3. Select the repository.
4. Use these settings:
   - Root Directory: `GuardNet`
   - Build Command: `pip install -r requirements.txt`
   - Start Command: `gunicorn wsgi:app`
   - Environment: `Python`
5. Add environment variables:
   - `GUARDNET_SECRET_KEY`: a long random secret value
   - `GUARDNET_DATABASE_PATH`: `/tmp/guardnet.db`
   - `GUARDNET_REPORT_FOLDER`: `/tmp/guardnet-reports`
   - `FLASK_DEBUG`: `0`
6. Deploy.

## Railway

Use:

```bash
pip install -r requirements.txt
gunicorn wsgi:app
```

Environment variables:

```bash
GUARDNET_SECRET_KEY=change-this-secret
GUARDNET_DATABASE_PATH=/tmp/guardnet.db
GUARDNET_REPORT_FOLDER=/tmp/guardnet-reports
FLASK_DEBUG=0
```

## Local Production Test

From the `GuardNet` folder:

```bash
../.venv/bin/pip install -r requirements.txt
../.venv/bin/gunicorn wsgi:app
```

Then open:

```text
http://127.0.0.1:8000
```

## Notes

- The app uses SQLite, which is fine for demos and coursework.
- On free hosting tiers, `/tmp` storage may reset after redeploys or restarts.
- For a real production system, move scan history to PostgreSQL and store PDF reports in persistent object storage.
- Only scan websites you own, demo vulnerable sites, or targets where you have explicit permission.
