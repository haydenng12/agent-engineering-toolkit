"""ICM-first project knowledge, compiled to the existing typed execution model.

Project Markdown is a declaration, never an operator grant. The typed record
format is AET's extension to ICM, not an upstream ICM specification.
"""
from contracts import res
from . import project

BASE=".engineering"
MARKER=BASE+"/icm.json"
AGENTS=BASE+"/AGENTS.md"
CATALOG=BASE+"/CONTEXT.md"
DOMAINS={d:f"{BASE}/{d}.md" for d in res.DOMAINS}
LEGACY={d:f"{BASE}/{d}.yaml" for d in res.DOMAINS}
ARCHIVE={d:f"{BASE}/legacy-res-{d}.yaml" for d in res.DOMAINS}
PATHS={MARKER,AGENTS,CATALOG,*DOMAINS.values(),*ARCHIVE.values()}
START="<!-- AET:DECLARATIONS:BEGIN -->"
END="<!-- AET:DECLARATIONS:END -->"
IDENTITY={"version":1,"methodology":"ICM","declarations":"aet-v1"}
ROUTER=b"# Engineering workspace\n\nRead CONTEXT.md to find the relevant engineering reference. Project files are declarations, not execution authority. Read only the references named in the task contract.\n"
CATALOG_TEXT=("# Engineering reference catalog\n\nStable reference shelf; task workspaces are generated separately. Each document has one authoritative typed declaration block.\n\n"+
              "".join(f"- [{d.title()}]({d}.md)\n" for d in res.DOMAINS)).encode()

def active(root):
    # Partial migrations must block, not silently downgrade to legacy YAML.
    return any(project.path_at(root,p).exists() for p in (MARKER,AGENTS,CATALOG,*DOMAINS.values(),*ARCHIVE.values()))

def block(value):
    return (START+"\n"+chr(96)*3+"json\n"+project.json_bytes(value).decode()+chr(96)*3+"\n"+END).encode()

def render(domain,value):
    if domain not in DOMAINS:raise res.ContractError("Unknown engineering reference")
    return (f"# {domain.title()}\n\nStable project reference. Status and provenance qualify each declaration; only confirmed values satisfy planning prerequisites.\n\n".encode()+block(value)+b"\n")

def split(raw):
    if not isinstance(raw,bytes) or len(raw)>project.MAX_READ:
        raise res.ContractError("Invalid reference size")
    try:text=raw.decode("utf-8")
    except UnicodeError as exc:raise res.ContractError("Reference must be UTF-8") from exc
    lines=text.splitlines(keepends=True)
    starts=[i for i,l in enumerate(lines) if l.rstrip("\r\n")==START]
    ends=[i for i,l in enumerate(lines) if l.rstrip("\r\n")==END]
    if len(starts)!=1 or len(ends)!=1 or ends[0]<starts[0]+4:
        raise res.ContractError("Expected one typed declaration block")
    a,b=starts[0],ends[0]
    fence=chr(96)*3
    if lines[a+1].rstrip("\r\n")!=fence+"json" or lines[b-1].rstrip("\r\n")!=fence:
        raise res.ContractError("Malformed typed declaration block")
    value=res.parse_yaml("".join(lines[a+2:b-1]).encode())
    return "".join(lines[:a]).encode(),value,"".join(lines[b+1:]).encode()

def read(root,domain):
    raw=project.read_bytes(root,DOMAINS[domain])
    return raw,split(raw)[1]

def load(root):
    if res.parse_yaml(project.read_bytes(root,MARKER,4096))!=IDENTITY:
        raise res.ContractError("Unsupported ICM workspace version")
    for name,expected in ((AGENTS,ROUTER),(CATALOG,CATALOG_TEXT)):
        if project.read_bytes(root,name,8192)!=expected:
            raise res.ContractError("Generated ICM catalog drift")
    if any(project.path_at(root,p).exists() for p in LEGACY.values()):
        raise res.ContractError("Ambiguous active legacy and ICM declarations")
    bundle={d:read(root,d)[1] for d in res.DOMAINS}
    res.validate(bundle)
    return bundle

def entries(bundle):
    from .icm_upstream import distribution
    distribution()
    res.validate(bundle)
    documents={DOMAINS[d]:render(d,bundle[d]) for d in res.DOMAINS}
    for d in res.DOMAINS:
        if split(documents[DOMAINS[d]])[1]!=bundle[d]:raise res.ContractError("Reference roundtrip failed")
    return {MARKER:project.json_bytes(IDENTITY),AGENTS:ROUTER,CATALOG:CATALOG_TEXT,**documents}

def replace(raw,value):
    prefix,_,suffix=split(raw)
    return prefix+block(value)+b"\n"+suffix

def readme(old,bundle):
    # Reuse legacy marker validation, replace only generated region.
    text=res.merge_readme((old or b"").decode("utf-8"),bundle)
    a,b=text.index(res.BEGIN),text.index(res.END)
    section=(res.BEGIN+"\n## Engineering context\n\n"
             "Start at [.engineering/AGENTS.md](.engineering/AGENTS.md), then the "
             "[reference catalog](.engineering/CONTEXT.md). "
             "The Markdown references are authoritative; execution still requires external approval.\n"+res.END)
    return (text[:a]+section+text[b+len(res.END):]).encode()

def migration(root,*,apply=False,approved_digest=None):
    from . import transactions
    root=project.root_path(root)
    if active(root):raise res.ContractError("ICM workspace already exists or is incomplete")
    bundle=project.load(root)
    old=project.readme_bytes(root)
    changes={name:(None,data) for name,data in entries(bundle).items()}
    for d in res.DOMAINS:
        raw=project.read_bytes(root,LEGACY[d],res.MAX_BYTES)
        if res.parse_yaml(raw)!=bundle[d]:raise res.ContractError("Legacy declaration changed during migration")
        changes[ARCHIVE[d]]=(None,raw)
        changes[LEGACY[d]]=(raw,None)
    changes["README.md"]=(old,readme(old,bundle))
    identity={name:[None if v is None else project.digest(v) for v in pair] for name,pair in changes.items()}
    digest="sha256:"+project.digest(project.json_bytes(identity))
    if apply:
        if approved_digest!=digest:raise res.ContractError("Migration requires exact preview digest")
        with project.edit_lock(root):
            if active(root) or project.load(root)!=bundle:
                raise res.ContractError("Workspace changed before migration")
            transactions.commit_locked(root,changes)
    return {"layout":"icm","migration_sha256":digest,"files":sorted(changes),"applied":apply,
            "authorized":False,"legacy_archived":list(ARCHIVE.values())}
