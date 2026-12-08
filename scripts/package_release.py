"""Package staged source plus local trained models without credentials/runtime data."""
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import zipfile

ROOT = Path(__file__).resolve().parents[1]

def git(*args):
    return subprocess.check_output(['git', *args], cwd=ROOT)

def permitted(name):
    p = PurePosixPath(name)
    excluded = {'.git', '.venv', '__pycache__', '.pytest_cache', 'tmp', 'releases', '.ppt-preview'}
    return (not any(part in excluded for part in p.parts)
        and not (p.name.startswith('.env') and p.name != '.env.example')
        and not name.startswith('data/benchmarks/')
        and p.suffix not in {'.zip', '.db', '.pyc'}
        and not p.name.endswith(('.db-wal', '.db-shm')))

def main():
    staged_init = git('show', ':app/__init__.py').decode('utf-8-sig')
    version = re.search(r'__version__\s*=\s*"(\d+\.\d+\.\d+)"', staged_init).group(1)
    directory = ROOT / 'releases'
    directory.mkdir(exist_ok=True)
    archive = directory / f'llm-security-v{version}.zip'
    if archive.exists():
        raise SystemExit('Version archive already exists; increment the version.')
    prefix = f'llm-security-v{version}/'
    entries = {}
    for name in git('ls-files', '-z').decode().split('\0'):
        if name and permitted(name):
            entries[name] = git('show', ':' + name)
    for path in sorted((ROOT / 'models').glob('*.joblib')):
        entries[path.relative_to(ROOT).as_posix()] = path.read_bytes()
    if 'models/prompt_injection_low_fp.joblib' not in entries:
        raise SystemExit('Default trained model is missing; release would not be complete.')
    manifest = {'version': version, 'git_tree': git('write-tree').decode().strip(),
        'files': {p: hashlib.sha256(b).hexdigest() for p, b in entries.items()},
        'credentials_included': False, 'models_included': True}
    with zipfile.ZipFile(archive, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        for name, content in entries.items():
            z.writestr(prefix + name, content)
        z.writestr(prefix + 'RELEASE_MANIFEST.json', json.dumps(manifest, indent=2))
    with zipfile.ZipFile(archive) as z:
        assert z.testzip() is None
        for name, expected in manifest['files'].items():
            assert hashlib.sha256(z.read(prefix + name)).hexdigest() == expected
        assert all(permitted(n.removeprefix(prefix)) for n in z.namelist())
    checksum = hashlib.sha256(archive.read_bytes()).hexdigest()
    archive.with_suffix('.zip.sha256').write_text(f'{checksum}  {archive.name}\n', encoding='ascii')
    print(json.dumps({'archive': str(archive), 'version': version, 'files': len(entries), 'bytes': archive.stat().st_size, 'sha256': checksum}))

if __name__ == '__main__':
    main()
