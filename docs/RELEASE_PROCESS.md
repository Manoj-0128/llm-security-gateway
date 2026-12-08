# Incremental versions and local copies

Each approved release receives a new version. Current release: **v0.5.2**.
The next ordinary update is **v0.5.3**, followed by **v0.5.4**, and so on.
Use a minor/major increment only when deliberately planning a larger release.
Never reuse or overwrite a published tag or ZIP.

The version source is `app/__init__.py`. FastAPI and `/health` use it directly.
Update the README and changelog with the same release number.

1. Review changes, preserve evaluation limitations, and check for secrets.
2. Update the version and record validation in the changelog.
3. Stage only intended source, documentation, synthetic study data and reports.
4. Run `python scripts/package_release.py` to make a versioned ZIP in `releases/`.
   It uses Git's staged file contents and separately bundles local trained models.
5. Commit the release and create an annotated `v<version>` tag.
6. Push the commit and tag only when the user explicitly authorizes that release.
7. Verify the remote commit/tag and preserve the local ZIP and SHA-256 sidecar.

The ZIP includes tracked source/reports and `models/*.joblib`. It excludes `.env`,
Git internals, the virtual environment, runtime databases, caches, temporary files,
downloaded benchmarks, old ZIPs, and previous release archives. Model files remain
local and ignored by Git. A fresh Git clone requires restoring/training the models;
the local ZIP contains them. Use the existing workspace's `.env` locally if needed;
credentials are deliberately not copied into distributable archives.

Each archive contains a per-file checksum manifest. Its source-tree ID identifies
the staged Git contents; model hashes identify the additional local artifacts.
The working project itself stays at `C:/Users/Admin/Desktop/llm-security`.
