# NEKRONEX Event Scanner — FIX1

This package replaces the per-JAR FreshClam updater with Cisco Talos CVD-Update,
keeps its database and cooldown state in the GitHub Actions cache, validates
cached signatures with EICAR, and records safe stage-specific diagnostics.

## Validation

Run from this folder:

```powershell
python -m unittest discover -s tests -v
```

## Publish to the existing public repository

Copy these files over the same paths in your local clone of
`RinzlerVoid/NEKRONEX-Event-Scanner`, including the new workflow file:

- `scanner/worker.py`
- `.github/workflows/scan-event-jar.yml`
- `.github/workflows/scanner-health.yml` (new)
- `tests/test_worker.py`
- `README.md`
- `APPLY-FIX1.md` (deployment notes)

Then from the root of that clone:

```powershell
git add scanner/worker.py .github/workflows/scan-event-jar.yml .github/workflows/scanner-health.yml tests/test_worker.py README.md APPLY-FIX1.md
git commit -m "Fix ClamAV signature updates and scanner health checks"
git push origin main
```

The Supabase function has already been updated to require a successful
`scanner-health.yml` run for the current `main` revision within eight hours.
The health workflow runs automatically on push and every four hours. The scan
endpoint remains unavailable until that real ClamAV + EICAR check succeeds.
The endpoint also opens a circuit after a failed scan on the same revision.

No JARs, tokens, Supabase secrets, or GitHub secrets are included in this ZIP.
