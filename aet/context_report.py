"""Offline, escaped visualization of the validated upstream routing graph.

Upstream viz.py loads remote scripts and renders arbitrary Markdown as HTML.
Do not run that viewer on project knowledge. Reuse upstream graph generation,
render only safe structural metadata in a self-contained static report.
"""
from html import escape
from contracts import res
from . import project,sandbox_policy as sp,context_workspace as cw

def graph_svg(report):
    inputs=report["required_inputs"]+report.get("optional_inputs",[])
    height=max(260,52*len(inputs)+100)
    parts=[f"<svg viewBox='0 0 960 {height}' role='img' aria-label='ICM entry, stage and input graph'>"]
    def box(x,y,w,label,fill):
        parts.append(f"<rect x='{x}' y='{y}' width='{w}' height='42' rx='8' fill='{fill}' stroke='#91a6bc'/>")
        parts.append(f"<text x='{x+10}' y='{y+26}' font-size='12' fill='#172b4d'>{escape(label)}</text>")
    middle=height//2
    for x,label in ((10,"AGENTS.md"),(175,"CONTEXT.md"),(340,report["stage"])):
        box(x,middle-21,150,label,"#e8f0fb")
    for x in (160,325):parts.append(f"<path d='M{x} {middle} H{x+15}' stroke='#53799b' fill='none'/>")
    for i,name in enumerate(inputs):
        y=20+52*i
        parts.append(f"<path d='M490 {middle} H520 V{y+21} H550' stroke='#91a6bc' fill='none'/>")
        label=name if len(name)<52 else name[:26]+'…'+name[-22:]
        box(550,y,400,label,"#fff3db" if name in report.get("optional_inputs",[]) else "#e4f4ee")
    parts.append("</svg>")
    return "".join(parts)

def render(report):
    route=" → ".join(report["route"])
    edges="".join("<li><code>"+escape(a)+"</code> → <code>"+escape(b)+"</code></li>" for a,b in report["edges"])
    nodes="".join("<tr><td>"+escape(n)+"</td></tr>" for n in report["nodes"])
    inputs="".join("<li><code>"+escape(n)+"</code></li>" for n in report["required_inputs"])
    return ("<!doctype html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width, initial-scale=1'>"
      "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">"
      "<title>AET ICM workspace map</title><style>body{font:16px system-ui;max-width:1000px;margin:3rem auto;padding:0 1.5rem;color:#172b4d;background:#f7f9fc}"
      "h1,h2{color:#163b62}section{background:white;padding:1.2rem 1.6rem;margin:1rem 0;border:1px solid #d8e1eb;border-radius:12px}"
      "svg{width:100%;height:auto}code{overflow-wrap:anywhere}li{margin:.5rem 0}table{width:100%;border-collapse:collapse}td{padding:.5rem;border-bottom:1px solid #e0e6ed}</style></head>"
      "<body><h1>ICM workspace map</h1><p>Structural walk validated using pinned ICM Architect. Not a verification verdict.</p>"
      "<section><h2>Entry route</h2><p>"+escape(route)+"</p><p>Role: "+escape(report["role"])+" · Context bytes: "+str(report["bytes"])+" / "+str(report["max_bytes"])+"</p>"
      "<p><code>"+escape(report["context_sha256"])+"</code></p></section><section><h2>Reference graph</h2><ul>"+edges+
      "</ul>"+graph_svg(report)+"<p>Blue: routing · Green: required input · Amber: optional input.</p></section><section><h2>Required stage inputs</h2><ul>"+inputs+"</ul></section><section><h2>Markdown inventory</h2><table>"+nodes+
      "</table></section><section><h2>Expected output</h2><p>"+escape(report["output"])+"</p><p>"+escape(report["status"])+"</p></section></body></html>").encode("utf-8")

def write(root,workspace,digest,destination):
    root=project.root_path(root)
    workspace=sp.external_path(workspace,root)
    destination=sp.external_path(destination,root)
    if destination==workspace or destination.is_relative_to(workspace):
        raise res.ContractError("Visualization must not modify locked context")
    report=cw.walk(workspace,digest)
    with destination.open("xb") as stream:stream.write(render(report))
    return {"report":str(destination),"context_sha256":digest,"authorized":False}
