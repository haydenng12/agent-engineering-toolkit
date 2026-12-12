"""Pinned ICM Architect distribution and reviewed, bounded utility integration."""
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from contracts.res import ContractError
from . import project

COMMIT="8bc2f5610d3843b3ffa31a142effe6b6337fef3c"
ROOT=files("aet").joinpath("icm_vendor")
INVENTORY={"LICENSE","README.md","SKILL.md","references/core.md","references/forms.md",
           "references/system-map.md","references/bundle-from-sources.md",
           *("assets/templates/"+p for p in ("entry.md","CONTEXT.md","stage-CONTEXT.md","questionnaire.md",
              "context-map-node.md","context-map-schema.md","object.md","process.md","concept.md","source.md",
              "plan.md","claim.md","bundle-schema.md","keep-out.txt")),
           *("scripts/"+p for p in ("links.py","viz.py","index.py","quotes.py"))}

def distribution():
    """Verify the reviewed distribution, not an arbitrary candidate skill."""
    try:
        raw=ROOT.joinpath("UPSTREAM.json").read_bytes()
        manifest=json.loads(raw)
        if (set(manifest)!={"repository","commit","files"} or manifest["repository"]!="RinDig/icm-architect"
            or manifest["commit"]!=COMMIT or set(manifest["files"])!=INVENTORY):
            raise ContractError("Unapproved ICM distribution")
        data={}
        for name in sorted(INVENTORY):
            content=ROOT.joinpath(*name.split("/")).read_bytes()
            # Git blob identity is checked against the pinned commit inventory.
            actual=hashlib.sha1(b"blob "+str(len(content)).encode()+b"\0"+content).hexdigest()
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

def walk(lock,content):
    """Run actual upstream links.py on a private bounded routing projection.

    Copy only enumerated package paths. Reference bodies may contain arbitrary
    project-relative links (their origin is elsewhere) and hostile Markdown;
    the projection uses safe titles, not their content. Never scan a checkout.
    """
    identity,data=distribution()
    if identity!=lock["upstream"]:raise ContractError("ICM distribution changed since approval")
    stage=lock["stage"]
    routing={"AGENTS.md","CONTEXT.md",stage+"/CONTEXT.md"}
    with tempfile.TemporaryDirectory(prefix="aet-icm-") as tmp:
        root=Path(tmp)/"workspace";root.mkdir()
        for name,raw in content.items():
            target=project.path_at(root,name)
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(raw if name in routing else (("# "+target.stem+"\n").encode() if target.suffix==".md" else b"present\n"))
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
                "route":["AGENTS.md","CONTEXT.md",stage+"/CONTEXT.md"],"links_valid":True,"authorized":False}
