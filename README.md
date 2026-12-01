# NEKRONEX Event Scanner

A one-shot ClamAV worker for private Minecraft mod JARs uploaded through
NEKRONEX Event Studio. The public repository contains **source code only**.
Actual JAR bytes remain in the private Supabase quarantine bucket, are streamed
to a temporary GitHub-hosted runner over an authenticated Edge Function, and
are deleted from the runner when the job ends.

## Security model

1. Supabase authenticates the event organizer and validates the pending asset.
2. Supabase creates a fresh random, one-run `worker_ref` and sends that handle
   to GitHub `workflow_dispatch`. The internal Supabase asset UUID, event ID,
   user ID, file name, digest, object path, signed URLs, JAR bytes and credentials
   are not workflow inputs. The worker reference is not a download credential.
3. The workflow is the only trigger in the scanner repository. It does not run
   on pull requests, pushes, issues, or forks.
4. The runner authenticates to the Edge Function with
   `NEKRONEX_EVENT_WORKER_TOKEN` plus the one-run `worker_ref`, downloads the
   private quarantine stream,
   checks the SHA-256 and byte count, validates the JAR's ZIP structure and
   loader metadata, refreshes ClamAV signatures with Cisco Talos CVD-Update,
   executes an EICAR self-test, and scans the actual JAR. The CVD database and
   updater cooldown state are cached by GitHub Actions; the cache is saved even
   when a later scan stage fails.
5. The runner posts only a verdict, digest, byte count, loader, engine version,
   signature database version, and each part's SHA-256. Supabase independently hashes every stored
   part, compares the final digest/size/loader, promotes the parts to the final
   private bucket, and changes the row to `published` only when every check
   succeeds.
6. Errors and timeouts fail closed. The JAR remains quarantined and is never
   listed to collaborators. No GitHub artifacts are created. The Actions cache
   contains only public ClamAV databases and CVD-Update state, never uploads.

The shared worker token is a bearer credential. Anyone who can modify the
protected `main` workflow can access it during a run; prohibit direct pushes
and review every workflow change before merging.

## Deploy

Create a **public** GitHub repository named `RinzlerVoid/NEKRONEX-Event-Scanner`
and push this directory to its `main` branch. Do not copy project files or JARs
into this repository.

### 1. GitHub Actions configuration

In **Settings → Secrets and variables → Actions** add:

- Repository variable `NEKRONEX_EVENT_FUNCTION_URL`:
  `https://wxkuqkdntlgfqftxpgou.supabase.co/functions/v1/nekronex-event-asset`
- Repository variable `NEKRONEX_EVENT_WORKER_TOKEN_SHA256`: the lowercase
  SHA-256 fingerprint of the worker token (safe to expose as a verifier; it
  does not reveal the random token).
- Repository secret `NEKRONEX_EVENT_WORKER_TOKEN`: a random secret of at least
  32 characters. Generate the token and its verifier locally; do not send the
  token in chat.

Generate both values locally with Node.js (copy the token only into the two
secret stores, and the fingerprint only into the repository variable):

```powershell
node -e "const c=require('crypto'); const t=c.randomBytes(48).toString('base64url'); console.log('TOKEN='+t); console.log('SHA256='+c.createHash('sha256').update(t).digest('hex'))"
```

### 2. Supabase Edge Function secrets

In the `Nekronex-social` project, open **Edge Functions → Secrets** and add:

- `NEKRONEX_GITHUB_REPOSITORY=RinzlerVoid/NEKRONEX-Event-Scanner`
- `NEKRONEX_GITHUB_ACTIONS_TOKEN=<fine-grained token>`
- `NEKRONEX_EVENT_WORKER_TOKEN=<the same random worker token from step 1>`

Create the fine-grained personal access token for **only** this repository and
grant **Actions: Read and write**. Do not grant administration, contents write,
issues, pull requests, or access to other repositories. The token is stored
only in Supabase Edge Function secrets, never in this public repository.

### 3. Protect the workflow source

Protect `main` and require review before merging workflow changes. The public
workflow intentionally has no PR trigger and uses pinned action commit SHAs.
Do not enable workflow runs from fork pull requests or add a job that uploads
artifacts or prints environment variables.

### 4. Enable RC78

Apply the RC78 migration and deploy the `nekronex-event-asset` Edge Function
with JWT verification disabled at the gateway. The function validates normal
users against Supabase Auth itself; the two worker-only actions require the
separate 32+ character `NEKRONEX_EVENT_WORKER_TOKEN`. Without all required
secrets, an active workflow, and a successful scanner-health run for the current
`main` revision within the last eight hours, status remains unavailable and
publication is blocked.

## Testing

The scanner's unit tests use only Python's standard library:

```bash
python -m unittest discover -s tests -v
```

A real scan additionally requires `clamav`, `cvdupdate==1.2.0`, DNS/network
access to ClamAV signature services, and the Supabase Edge Function secrets above.
The `scanner-health.yml` workflow verifies the CVD database and EICAR detection
on every push to `main` and every four hours. Event uploads remain unavailable
until this check succeeds.

## Resource and privacy limits

- Maximum logical JAR size: 128 MiB.
- ZIP expansion ceiling: 200 MiB; per-entry ceiling: 180 MiB.
- Maximum 20,000 ZIP entries; maximum compression ratio 1000:1.
- GitHub-hosted `ubuntu-24.04` standard runners are used.
- The runner is temporary; the JAR is stored under a temporary directory and
  is removed when the job finishes.
- No JAR is uploaded to GitHub, cached, committed, or attached as an artifact.
