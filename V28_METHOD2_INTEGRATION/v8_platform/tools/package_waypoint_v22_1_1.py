"""Independent V22.1.1 archive, no overwrites; final archive hash is external."""
from pathlib import Path
import hashlib, json, zipfile

ROOT=Path(__file__).resolve().parents[2]
EXCLUDE={'node_modules','.venv','venv','__pycache__','.pytest_cache','.git','dist','.mypy_cache','.ruff_cache'}


def included(p):
    rel=p.relative_to(ROOT)
    return p.is_file() and not any(x in EXCLUDE or x.endswith('.egg-info') for x in rel.parts) and p.suffix not in {'.pyc','.pyo','.tsbuildinfo','.zip'} and p.name != '.coverage' and rel.as_posix() != 'SHA256_FILES.json'


def package(output):
    if output.exists():raise FileExistsError(f'Refusing to overwrite {output}')
    files=sorted(p for p in ROOT.rglob('*') if included(p))
    hashes={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (ROOT/'SHA256_FILES.json').write_text(json.dumps(hashes,ensure_ascii=False,indent=2),encoding='utf8')
    prefix='无人机网络攻防仿真平台_V22.1.1/'
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in [*files,ROOT/'SHA256_FILES.json']:z.write(p,prefix+p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(output) as z:
        assert z.testzip() is None
        for rel,h in hashes.items():assert hashlib.sha256(z.read(prefix+rel)).hexdigest()==h
        assert not any(part in EXCLUDE for name in z.namelist() for part in Path(name).parts)
    result=dict(archive=output.name,sha256=hashlib.sha256(output.read_bytes()).hexdigest(),bytes=output.stat().st_size,files=len(files)+1,every_file_verified=True)
    (output.parent/'V22.1.1_SHA256.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps(result,ensure_ascii=False,indent=2))
    return result


if __name__=='__main__':package(ROOT.parent/'无人机网络攻防仿真平台_V22.1.1.zip')
