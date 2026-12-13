"""Pinned ICM Architect distribution and reviewed, bounded utility integration."""
import hashlib
from importlib.resources import files
import json
import posixpath
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile

from contracts.res import ContractError
from . import project

COMMIT="8bc2f5610d3843b3ffa31a142effe6b6337fef3c"
MANIFEST_BLOB="47f5d12057fbca9b71e858fcd3d38a109a02acb0"
ROOT=files("aet").joinpath("icm_vendor")
INVENTORY={"LICENSE","README.md","SKILL.md","references/core.md","references/forms.md",
           "references/system-map.md","references/bundle-from-sources.md",
           *("assets/templates/"+p for p in ("entry.md","CONTEXT.md","stage-CONTEXT.md","questionnaire.md",
              "context-map-node.md","context-map-schema.md","object.md","process.md","concept.md","source.md",
              "plan.md","claim.md","bundle-schema.md","keep-out.txt")),
           *("scripts/"+p for p in ("links.py","viz.py","index.py","quotes.py"))}

def blob(raw):
    return hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()

def distribution():
    """Verify the reviewed distribution, not an arbitrary candidate skill."""
    try:
        raw=ROOT.joinpath("UPSTREAM.json").read_bytes()
        if blob(raw)!=MANIFEST_BLOB:raise ContractError("Unapproved ICM manifest identity")
        manifest=json.loads(raw)
        if (set(manifest)!={"repository","commit","files"} or manifest["repository"]!="RinDig/icm-architect"
            or manifest["commit"]!=COMMIT or set(manifest["files"])!=INVENTORY):
            raise ContractError("Unapproved ICM distribution")
        data={}
        for name in sorted(INVENTORY):
            content=ROOT.joinpath(*name.split("/")).read_bytes()
            # Git blob identity is checked against the pinned commit inventory.
            actual=blob(content)
            if actual!=manifest["files"][name]:
                raise ContractError("ICM upstream file identity mismatch: "+name)
            data[name]=content
    except (OSError,ValueError,TypeError,KeyError) as exc:
        raise ContractError("Pinned ICM distribution unavailable") from exc
    identity={"repository":manifest["repository"],"commit":COMMIT,
              "manifest_sha256":"sha256:"+project.digest(raw),
              "content_sha256":"sha256:"+project.digest(project.json_bytes({p:project.digest(v) for p,v in data.items()}))}
    return identity,data

def stage_contract(data,stage,inputs,process,output,check):
    """Use upstream's actual template headings; replace all example payload."""
    template=data["assets/templates/stage-CONTEXT.md"].decode("utf-8")
    headings=[line for line in template.splitlines() if line.startswith("## ")]
    if headings!=["## Inputs","## Process","## Outputs","## Check"]:
        raise ContractError("Upstream stage template structure changed")
    # Only generated routing and inputs are analyzed by upstream; operator
    # guidance may describe literal paths that are not inputs.
    process=[line.replace("[","&#91;").replace("]","&#93;").replace(chr(96),"&#96;") for line in process]
    return ("\n".join(["# "+stage,"","One job: "+process[0],"",headings[0],*inputs,
            "","Do NOT load other stages or prior runs.","",headings[1],
            *[str(i)+". "+line for i,line in enumerate(process,1)],"",headings[2],
            "- "+chr(96)+output+chr(96)+" -> "+chr(96)+"output/"+chr(96),"",headings[3],check,
            "Only the controller may establish a successful check; this file grants no authority.",""])).encode()

def validate_routes(lock,content):
    """Independent cold walk through generated files; no guessed paths."""
    stage=lock["stage"]
    def links(name):
        return re.findall(r"\[[^\]]+\]\(([^)\s]+)\)",content[name].decode("utf-8"))
    if links("AGENTS.md")!=["CONTEXT.md"] or links("CONTEXT.md")!=[stage+"/CONTEXT.md"]:
        raise ContractError("ICM entry/catalog routing must be exact")
    path=stage+"/CONTEXT.md"
    lines=content[path].decode("utf-8").splitlines()
    headers=[line for line in lines if line.startswith("## ")]
    if headers!=["## Inputs","## Process","## Outputs","## Check"]:
        raise ContractError("Invalid stage contract sections")
    start=lines.index("## Inputs")
    end=lines.index("## Process")
    seen={}
    for line in lines[start+1:end]:
        if not line.startswith("- "):continue
        match=re.fullmatch(r"- (Working \(this run\)|Reference \(every run\)|Optional reference): "+chr(96)+r"([^"+chr(96)+r"]+)"+chr(96)+r"(?: .*)?",line)
        if not match:raise ContractError("Invalid stage input declaration")
        label,relative=match.groups()
        target=posixpath.normpath(posixpath.join(stage,relative))
        if relative.startswith("/") or target not in content or target in seen:
            raise ContractError("Unapproved, missing or duplicate stage input")
        seen[target]=label
    expected={stage+"/task.json":"Working (this run)",
              **{a["path"]:"Working (this run)" for a in lock["artifacts"]},
              **{r["path"]:("Optional reference" if r["path"] in lock["optional"] else "Reference (every run)") for r in lock["references"]}}
    if seen!=expected:raise ContractError("Stage contract input inventory mismatch")
    expected_links=["../"+r["path"] for r in lock["references"]]
    if links(path)!=expected_links:raise ContractError("Stage reference links differ from approved inventory")
    from .workflow import OUTPUTS
    required="- "+chr(96)+OUTPUTS[lock["role"]]+chr(96)+" -> "+chr(96)+"output/"+chr(96)
    section=lines[lines.index("## Outputs")+1:lines.index("## Check")]
    if [line for line in section if line.strip()]!=[required]:
        raise ContractError("Stage output does not match required role contract")
    return {"route":["AGENTS.md","CONTEXT.md",path],"inputs":list(seen),"output":stage+"/output/"+OUTPUTS[lock["role"]]}

def export(root,destination,approved_digest):
    """Install the pinned skill into a new operator-selected folder, never auto-load it."""
    from . import sandbox_policy as sp
    identity,data=distribution()
    if approved_digest!=identity["content_sha256"]:
        raise ContractError("Skill export requires approved distribution digest")
    destination=sp.external_path(destination,project.root_path(root))
    if destination.name!="icm-architect":raise ContractError("Upstream skill folder must be named icm-architect")
    destination.mkdir(mode=0o700)
    try:
        for name,raw in data.items():
            target=project.path_at(destination,name)
            target.parent.mkdir(parents=True,exist_ok=True)
            with target.open("xb") as stream:stream.write(raw)
        (destination/"UPSTREAM.json").write_bytes(ROOT.joinpath("UPSTREAM.json").read_bytes())
    except BaseException:
        shutil.rmtree(destination)
        raise
    return {**identity,"directory":str(destination),"authorized":False}

def walk(lock,content):
    """Run actual upstream links.py on a private bounded routing projection.

    Copy only enumerated package paths. Reference bodies may contain arbitrary
    project-relative links (their origin is elsewhere) and hostile Markdown;
    the projection uses safe titles, not their content. Never scan a checkout.
    """
    identity,data=distribution()
    if identity!=lock["upstream"]:raise ContractError("ICM distribution changed since approval")
    cold=validate_routes(lock,content)
    stage=lock["stage"]
    # Regenerate the already-validated routing projection from enumerated paths.
    # Do not pass arbitrary imports or reference prose to a host filesystem walker.
    routing={"AGENTS.md":b"# Entry\n\n[Catalog](CONTEXT.md)\n",
             "CONTEXT.md":f"# Catalog\n\n[Stage]({stage}/CONTEXT.md)\n".encode(),
             stage+"/CONTEXT.md":("# Stage\n\n## Inputs\n"+"\n".join("- Reference: "+chr(96)+posixpath.relpath(p,stage)+chr(96) for p in cold["inputs"])+"\n\n## References\n"+"\n".join("[Reference](../"+r["path"]+")" for r in lock["references"])+"\n").encode()}
    with tempfile.TemporaryDirectory(prefix="aet-icm-") as tmp:
        root=Path(tmp).resolve()/"workspace";root.mkdir()
        for name,raw in content.items():
            target=project.path_at(root,name)
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(routing[name] if name in routing else (("# "+target.stem+"\n").encode() if target.suffix==".md" else b"present\n"))
        (root/stage/"output").mkdir()
        script=Path(tmp)/"links.py";script.write_bytes(data["scripts/links.py"])
        graph=Path(tmp)/"graph.jsonl"
        try:
            result=subprocess.run([sys.executable,"-I","-S",str(script),str(root),"--graph",str(graph)],
                                  cwd=tmp,stdin=subprocess.DEVNULL,capture_output=True,timeout=10,check=False)
        except (OSError,subprocess.TimeoutExpired) as exc:
            raise ContractError("Pinned ICM link validator failed to execute") from exc
        if result.returncode or len(result.stdout)>65536 or not graph.is_file() or graph.stat().st_size>65536:
            raise ContractError("ICM link or input validation failed")
        try:items=[json.loads(line) for line in graph.read_text(encoding="utf-8").splitlines()]
        except (ValueError,UnicodeError) as exc:raise ContractError("Invalid upstream link graph") from exc
        nodes={item["node"] for item in items if "node" in item}
        edges={tuple(item["edge"]) for item in items if "edge" in item}
        expected={name for name in content if name.endswith(".md")}
        if nodes!=expected or any(a not in expected or b not in expected for a,b in edges):
            raise ContractError("Upstream graph escaped approved inventory")
        if ("AGENTS.md","CONTEXT.md") not in edges or ("CONTEXT.md",stage+"/CONTEXT.md") not in edges:
            raise ContractError("ICM entry routing incomplete")
        return {"upstream":identity,"nodes":sorted(nodes),"edges":[list(e) for e in sorted(edges)],
                "route":cold["route"],"links_valid":True,"authorized":False}
