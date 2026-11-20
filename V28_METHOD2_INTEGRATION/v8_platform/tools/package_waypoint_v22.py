"""Package the standalone V22 source, static dataset and verification evidence.

Refuses to overwrite any existing archive. Does not touch V21 or Git history.
"""
from pathlib import Path
import argparse
import hashlib
import json
import zipfile

ROOT=Path(__file__).resolve().parents[2]
EXCLUDE={'node_modules','.venv','venv','__pycache__','.pytest_cache','.git','dist','.mypy_cache','.ruff_cache'}


def included(p):
    rel=p.relative_to(ROOT)
    return p.is_file() and not any(x in EXCLUDE or x.endswith('.egg-info') for x in rel.parts) and p.suffix not in {'.pyc','.pyo','.tsbuildinfo','.zip'} and p.name not in {'.coverage','verification-placeholder.log','SHA256_FILES.json'}


def package(output):
    if output.exists():
        raise FileExistsError(f'Refusing to overwrite: {output}')
    files=sorted(p for p in ROOT.rglob('*') if included(p))
    hashes={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (ROOT/'SHA256_FILES.json').write_text(json.dumps(hashes,ensure_ascii=False,indent=2),encoding='utf8')
    files.append(ROOT/'SHA256_FILES.json')
    output.parent.mkdir(parents=True,exist_ok=True)
    prefix='无人机网络攻防仿真平台_V22/'
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as archive:
        for p in files:
            archive.write(p,prefix+p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(output) as archive:
        assert archive.testzip() is None
        assert len(archive.namelist())==len(files)
        for rel,sha in hashes.items():
            assert hashlib.sha256(archive.read(prefix+rel)).hexdigest()==sha,rel
        assert not any(part in EXCLUDE for name in archive.namelist() for part in Path(name).parts)
    result={'archive':output.name,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'bytes':output.stat().st_size,'files':len(files),'every_file_verified':True}
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return result


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,default=ROOT.parent/'无人机网络攻防仿真平台_V22.zip')
    args=parser.parse_args()
    package(args.output.resolve())
