"""Seal a standalone V25.1 archive; never overwrite and never self-hash."""
from pathlib import Path
import hashlib,json,zipfile
ROOT=Path(__file__).resolve().parents[2]
EXCLUDE={'node_modules','.venv','venv','__pycache__','.pytest_cache','.git','dist','.mypy_cache','.ruff_cache','runtime-tools','delivery'}
def included(p):
    r=p.relative_to(ROOT)
    return p.is_file() and not any(x in EXCLUDE or x.endswith('.egg-info') for x in r.parts) and p.suffix not in {'.pyc','.pyo','.tsbuildinfo','.zip'} and p.name!='.coverage' and r.as_posix()!='SHA256_FILES.json'
def package():
    delivery=ROOT/'delivery';delivery.mkdir(exist_ok=True)
    output=delivery/'无人机网络攻防仿真平台_V25.1.zip'
    if output.exists():raise FileExistsError(output)
    files=sorted(p for p in ROOT.rglob('*') if included(p))
    hashes={p.relative_to(ROOT).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (ROOT/'SHA256_FILES.json').write_text(json.dumps(hashes,ensure_ascii=False,indent=2),encoding='utf8')
    prefix='无人机网络攻防仿真平台_V25.1/'
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in [*files,ROOT/'SHA256_FILES.json']:z.write(p,prefix+p.relative_to(ROOT).as_posix())
    with zipfile.ZipFile(output) as z:
        assert z.testzip() is None
        for rel,h in hashes.items():assert hashlib.sha256(z.read(prefix+rel)).hexdigest()==h
    result={'archive':output.name,'sha256':hashlib.sha256(output.read_bytes()).hexdigest(),'bytes':output.stat().st_size,'files':len(files)+1,'all_member_hashes_verified':True}
    (delivery/'V25.1_SHA256.json').write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf8')
    print(json.dumps(result,ensure_ascii=False,indent=2))
if __name__=='__main__':package()
