"""AET engineering control plane."""
import argparse
import json
from pathlib import Path
import sys

from contracts import res
from . import project, adapters, transactions, questionnaire


def verify_plan(root, mode):
    root = project.root_path(root)
    bundle = project.load(root)
    result = res.readiness(bundle,"verify")
    blockers = list(result["blockers"])
    checks = []
    runtimes = []
    if not blockers:
        for runtime in res.get(bundle,"environment","runtimes"):
            try:
                plan = adapters.resolve(runtime)
                plan["lockfile_sha256"]=project.digest(project.read_bytes(root,plan["lockfile"]))
                runtimes.append(plan)
            except (OSError,res.ContractError) as exc:
                blockers.append(f"{runtime['id']}: {exc}")
        for check in res.get(bundle,"verification","checks"):
            if mode not in check["profiles"]:
                continue
            if not project.path_at(root,check["command"]["cwd"]).is_dir():
                blockers.append(f"{check['id']}: working directory missing")
            checks.append(check)
        if not checks:
            blockers.append("No checks selected")
    changes = project.drift(root)["changes"]
    if any(c["path"] != "README.md" for c in changes):
        blockers.append("Discovery source drift; reconcile the declarations before execution planning")
    return {"mode":mode,"ready_for_planning":not blockers,"authorized":False,
            "drift":changes,
            "execution":"not implemented; requires Phase 1C sandbox",
            "blockers":blockers,"runtimes":runtimes,"checks":checks,
            "setup":res.get(bundle,"environment","setup") if not blockers else None,
            "services":res.get(bundle,"environment","services") if mode=="full" and not blockers else [],
            "migrations":res.get(bundle,"environment","migrations") if mode=="full" and not blockers else [],
            "seed":res.get(bundle,"environment","seed") if mode=="full" and not blockers else []}


def main(argv=None):
    parser=argparse.ArgumentParser(prog="aet",description=__doc__)
    parser.add_argument("--project",type=Path,default=Path("."))
    sub=parser.add_subparsers(dest="action",required=True)
    for name in ("init","onboard","discover"):
        p=sub.add_parser(name)
        p.add_argument("--location",action="append",default=None,help="Explicit repository-relative config directory")
        if name!="discover":
            p.add_argument("--apply",action="store_true")
            p.add_argument("--layout",choices=["icm","res"],default="icm",help="ICM primary; legacy RES compatibility")
    icm=sub.add_parser("icm",help="Migrate engineering knowledge to ICM")
    icm.add_argument("operation",choices=["migrate","map","analyze","upstream","workflow"])
    icm.add_argument("--changed",action="append",default=[],help="Explicit changed repository-relative path for advisory impact map")
    icm.add_argument("--template",choices=["bugfix","feature","audit","exploration"])
    icm.add_argument("--workflow",type=Path)
    icm.add_argument("--output",type=Path)
    icm.add_argument("--source-file",action="append",default=[])
    icm.add_argument("--python-root",action="append",default=[])
    icm.add_argument("--typescript-archive",type=Path)
    icm.add_argument("--apply",action="store_true")
    icm.add_argument("--approve-digest")
    context=sub.add_parser("context",help="Plan or prepare a scoped ICM task workspace")
    context.add_argument("operation",choices=["plan","prepare","check","walk","visualize"])
    context.add_argument("--role",choices=["explorer","implementer","reviewer"])
    context.add_argument("--task",type=Path,help="Operator-owned task JSON outside the project")
    context.add_argument("--template",choices=["bugfix","feature","audit","exploration"])
    context.add_argument("--workflow",type=Path)
    context.add_argument("--stage")
    context.add_argument("--changed",action="append",default=[])
    context.add_argument("--source-file",action="append",default=[])
    context.add_argument("--python-root",action="append",default=[])
    context.add_argument("--typescript-archive",type=Path)
    context.add_argument("--delivery",choices=["eager","progressive"],default="eager")
    context.add_argument("--report",type=Path)
    context.add_argument("--artifacts",type=Path,help="Operator-owned directory of digest-named working artifacts")
    context.add_argument("--reference",action="append",default=[])
    context.add_argument("--max-bytes",type=int,default=32768)
    context.add_argument("--output",type=Path)
    context.add_argument("--approve-digest")
    artifact=sub.add_parser("artifact",help="Manage explicit digest-addressed working artifacts")
    artifact.add_argument("operation",choices=["plan","add","inspect"])
    artifact.add_argument("--source",type=Path)
    artifact.add_argument("--store",type=Path)
    artifact.add_argument("--approve-digest")
    artifact.add_argument("--apply",action="store_true")
    exploration=sub.add_parser("explore",help="Optional agent-led onboarding handoff")
    exploration.add_argument("operation",choices=["plan","import"])
    exploration.add_argument("--result",type=Path)
    exploration.add_argument("--apply",action="store_true")
    sandbox=sub.add_parser("sandbox",help="Offline, operator-approved Linux Docker sandbox")
    sandbox.add_argument("operation",choices=["doctor","run","recover","stage"])
    sandbox.add_argument("--state",type=Path,required=True)
    sandbox.add_argument("--grant",type=Path)
    sandbox.add_argument("--role",choices=["implementer","reviewer","explorer"],default="explorer")
    sandbox.add_argument("--apply",action="store_true")
    sandbox.add_argument("--run-id")
    sandbox.add_argument("--approve-digest")
    sandbox.add_argument("--commit",help="Full approved immutable Git commit ID")
    sandbox.add_argument("--export",action="store_true",help="Save bounded untrusted change proposal (offline implementer only)")
    sandbox.add_argument("--command-json",help="Explicit operator-approved argv as JSON")
    env=sub.add_parser("environment",help="Plan or provision offline test environment")
    env.add_argument("operation",choices=["plan","run"])
    env.add_argument("--grant",type=Path,required=True)
    env.add_argument("--state",type=Path)
    env.add_argument("--service-registry",type=Path,help="Operator-owned exact image profiles")
    env.add_argument("--topology",choices=["local","sidecars"],default="local")
    env.add_argument("--mode",choices=["quick","full"],default="full")
    env.add_argument("--approve-digest")
    env.add_argument("--apply",action="store_true")
    toolchain=sub.add_parser("toolchain",help="Operator-approved toolchain assembly and exact replay")
    toolchain.add_argument("operation",choices=["plan","build","restore"])
    toolchain.add_argument("--recipe",type=Path)
    toolchain.add_argument("--assets",type=Path)
    toolchain.add_argument("--state",type=Path)
    toolchain.add_argument("--archive",type=Path)
    toolchain.add_argument("--lock",type=Path)
    toolchain.add_argument("--approve-digest")
    toolchain.add_argument("--apply",action="store_true")
    sub.add_parser("validate")
    recovery=sub.add_parser("recover")
    recovery.add_argument("--apply",action="store_true")
    questions=sub.add_parser("configure")
    questions.add_argument("--answers",type=Path,help="JSON answers file instead of interactive prompts")
    questions.add_argument("--apply",action="store_true")
    doctor=sub.add_parser("doctor")
    doctor.add_argument("--operation",choices=["docs","verify","services","review","release"],default="verify")
    docs=sub.add_parser("docs")
    docs_sub=docs.add_subparsers(dest="docs_action",required=True)
    sync=docs_sub.add_parser("sync")
    sync.add_argument("--apply",action="store_true")
    drift=sub.add_parser("drift")
    drift.add_argument("--acknowledge",metavar="REASON")
    drift.add_argument("--apply",action="store_true")
    drift.add_argument("--location",action="append",help="Add explicitly reviewed configuration directory")
    field=sub.add_parser("set-field")
    field.add_argument("domain",choices=res.DOMAINS)
    field.add_argument("field")
    field.add_argument("--value-json",default="null")
    field.add_argument("--status",choices=["confirmed","inferred","unknown","not_applicable","stale"],required=True)
    field.add_argument("--source")
    field.add_argument("--reason")
    field.add_argument("--apply",action="store_true")
    sub.add_parser("compatibility")
    harness=sub.add_parser("harness")
    harness.add_argument("operation",choices=["list","plan"])
    harness.add_argument("--profiles",type=Path,required=True,help="Explicit operator-owned file outside the project")
    harness.add_argument("--role",choices=["implementer","reviewer"],default="implementer")
    verify=sub.add_parser("verify")
    mode=verify.add_mutually_exclusive_group()
    mode.add_argument("--quick",action="store_const",const="quick",dest="mode")
    mode.add_argument("--full",action="store_const",const="full",dest="mode")
    verify.set_defaults(mode="full")
    verify.add_argument("--plan",action="store_true",required=True)
    from . import verification_cli
    verification_cli.arguments(sub)
    args=parser.parse_args(argv)
    try:
        root=args.project
        if args.action=="compatibility":
            result=adapters.MATRIX
        elif args.action=="harness":
            from .harness_registry import Registry, load_profiles
            from .harness_contract import Mode
            from .harness import Role
            registry=Registry(load_profiles(args.profiles,root))
            result={"profiles":registry.describe(),"authorized":False,"execution":"disabled until supervisor and live adapters"}
            if args.operation=="plan":
                bundle=project.load(root)
                record=bundle["review"][args.role]
                if record["status"]!="confirmed":
                    raise res.ContractError("Harness role declaration not confirmed")
                selection=record["value"]
                if "profile" not in selection:
                    raise res.ContractError("Legacy adapter declaration; set a logical harness profile explicitly")
                profile=registry.select(selection["profile"],Role(args.role),selection["model"],Mode.MANAGED)
                result.update(profile=profile.name,adapter=profile.adapter,model=selection["model"],
                              ready_for_planning=False,blockers=["No live adapter or trusted sandbox"])
        elif args.action in ("init","onboard","discover"):
            if args.action=="init":
                proposal=project.discover(root,["."])
                if proposal["sources"]:
                    raise res.ContractError("Existing configuration detected; use onboard")
            else:
                proposal=project.discover(root,args.location or ["."])
            result=proposal if args.action=="discover" else {
                **project.initialize(root,proposal,apply=args.apply,layout=args.layout),
                "hints":proposal["hints"],"authorized":False}
        elif args.action=="icm":
            from . import icm,icm_upstream,dependency_analysis
            if args.operation=="upstream":
                if args.apply:
                    if args.output is None or not args.approve_digest:raise res.ContractError("Skill export requires destination and exact approval")
                    result=icm_upstream.export(root,args.output,args.approve_digest)
                else:result=icm_upstream.distribution()[0]
            elif args.operation=="workflow":
                from . import workflow
                if args.apply:raise res.ContractError("Workflow description is read-only")
                result=workflow.describe(workflow.load(root,args.template,args.workflow))
            elif args.operation in ("map","analyze"):
                from . import context_map
                if args.apply or args.approve_digest:raise res.ContractError("Context analysis is read-only")
                analysis=dependency_analysis.analyze(root,args.source_file,python_roots=args.python_root or ["."] ,typescript_archive=args.typescript_archive) if args.source_file else None
                if args.operation=="analyze":
                    if analysis is None:raise res.ContractError("Select source files")
                    result=analysis
                else:result=context_map.impact(project.load(root),args.changed,analysis=analysis)
            else:
                if args.changed or args.source_file:raise res.ContractError("Changed paths are for context analysis")
                result=icm.migration(root,apply=args.apply,approved_digest=args.approve_digest)
        elif args.action=="context":
            from . import context_workspace as cw,context_report,dependency_analysis
            if args.operation in ("walk","visualize"):
                if args.output is None or not args.approve_digest:raise res.ContractError("Context inspection requires workspace and approved digest")
                if args.operation=="walk":result=cw.walk(args.output,args.approve_digest)
                else:
                    if args.report is None:raise res.ContractError("Visualization requires --report")
                    result=context_report.write(root,args.output,args.approve_digest,args.report)
            else:
                if args.role is None or args.task is None:raise res.ContractError("Context planning requires role and task")
                analysis=dependency_analysis.analyze(root,args.source_file,python_roots=args.python_root or ["."],typescript_archive=args.typescript_archive) if args.source_file else None
                options=dict(artifact_store=args.artifacts,template=args.template,workflow_path=args.workflow,stage_id=args.stage,
                             changed=args.changed,delivery=args.delivery,analysis=analysis)
                if args.operation=="plan":
                    result=cw.plan(root,args.role,args.task,args.reference,args.max_bytes,**options)
                else:
                    if args.output is None or not args.approve_digest:raise res.ContractError("Context operation requires workspace and approved digest")
                    if args.operation=="prepare":result=cw.prepare(root,args.role,args.task,args.reference,args.max_bytes,args.output,args.approve_digest,**options)
                    else:result=cw.freshness(root,args.output,args.approve_digest,args.role,args.task,args.reference,args.max_bytes,**options)
        elif args.action=="artifact":
            from . import artifacts
            if args.operation=="plan":
                if args.source is None or args.apply:raise res.ContractError("Artifact plan is read-only and requires source")
                result=artifacts.plan(root,args.source)
            elif args.operation=="add":
                if not all((args.store,args.source,args.approve_digest,args.apply)):raise res.ContractError("Artifact add requires store, source and exact approval")
                result=artifacts.add(root,args.store,args.source,args.approve_digest)
            else:
                if not args.store or not args.approve_digest or args.apply:raise res.ContractError("Artifact inspection requires store and digest")
                result=artifacts.inspect(root,args.store,args.approve_digest)
        elif args.action=="explore":
            from . import exploration
            if args.operation=="plan":
                if args.result is not None or args.apply:
                    raise res.ContractError("Explore plan is read-only")
                result=exploration.plan(root)
            else:
                if args.result is None:
                    raise res.ContractError("Explore import requires --result")
                result=exploration.import_result(root,exploration.load_result(args.result),apply=args.apply)
        elif args.action=="toolchain":
            from . import toolchain
            if args.operation=="plan":
                if not args.recipe or not args.assets or args.apply:
                    raise res.ContractError("Toolchain plan requires --recipe and --assets without --apply")
                result=toolchain.plan(root,args.recipe,args.assets)
            elif args.operation=="build":
                if not all((args.recipe,args.assets,args.state,args.archive,args.approve_digest,args.apply)):
                    raise res.ContractError("Toolchain build requires explicit inputs, archive and digest approval")
                result=toolchain.build(root,args.state,args.recipe,args.assets,args.archive,args.approve_digest)
            else:
                if not all((args.state,args.archive,args.lock,args.apply)):
                    raise res.ContractError("Toolchain restore requires explicit state, archive, lock and apply")
                result=toolchain.restore(root,args.state,args.archive,args.lock)
        elif args.action=="environment":
            from . import environment, sandbox_policy
            root=project.root_path(root)
            grant=sandbox_policy.load(args.grant,root)
            if args.operation=="plan":
                if args.apply or args.approve_digest:
                    raise res.ContractError("Environment planning is read-only")
                result=environment.plan(root,grant,args.mode,args.topology,args.service_registry)
            else:
                if not args.apply or args.state is None or not args.approve_digest:
                    raise res.ContractError("Environment run requires explicit state and digest approval")
                result=environment.run(root,args.state,grant,args.mode,args.approve_digest,args.topology,args.service_registry)
        elif args.action=="sandbox":
            from . import sandbox, sandbox_policy
            from .harness import Role
            root=project.root_path(root)
            if args.operation=="recover":
                result=sandbox.recover(root,args.state,apply=args.apply)
                result["clean"]=all(r["cleanup_confirmed"] for r in result["runs"])
            else:
                if args.grant is None:
                    raise res.ContractError("Sandbox requires external --grant")
                grant=sandbox_policy.load(args.grant,root)
                role=Role(args.role)
                if args.operation=="stage":
                    from .sandbox_apply import stage
                    result=stage(root,args.state,grant,args.run_id,approved_digest=args.approve_digest,apply=args.apply)
                elif args.operation=="doctor":
                    effective=sandbox_policy.effective(grant,project.load(root),role)
                    state=sandbox.init_state(root,args.state)
                    result={"backend":sandbox.Docker(state).info(effective),"authorized":False,
                            "live_harness":False,"network":"none","aggregate_limits":sandbox.limits(state)}
                else:
                    if not args.apply or args.command_json is None:
                        raise res.ContractError("Sandbox run requires --apply and explicit --command-json")
                    result=sandbox.execute(root,args.state,grant,role,json.loads(args.command_json),commit=args.commit,export=args.export)
                    result["clean"]=result["outcome"]=="completed" and result["cleanup_confirmed"]
        elif args.action=="recover":
            result=transactions.recover(root,apply=args.apply)
        elif args.action=="configure":
            result=questionnaire.configure(root,args.answers,apply=args.apply)
        elif args.action=="validate":
            project.load(root)
            result={"valid":True,"authorized":False}
        elif args.action=="doctor":
            result=res.readiness(project.load(root),args.operation)
        elif args.action=="docs":
            result=project.sync_docs(root,apply=args.apply)
        elif args.action=="drift":
            if (args.apply or args.location) and not args.acknowledge:
                raise res.ContractError("--apply requires --acknowledge REASON")
            result=project.acknowledge_drift(root,args.acknowledge,apply=args.apply,locations=args.location) if args.acknowledge else project.drift(root)
        elif args.action=="set-field":
            result=project.set_field(root,args.domain,args.field,json.loads(args.value_json),args.status,args.source,args.reason,apply=args.apply)
        elif args.action=="verification":
            result=verification_cli.dispatch(root,args)
            print(json.dumps(result,indent=2,ensure_ascii=True))
            return {"failed":1,"blocked":2}.get(result.get("verdict"),0)
        else:
            result=verify_plan(root,args.mode)
        print(json.dumps(result,indent=2,ensure_ascii=True))
        return int(result.get("ready_for_planning") is False or result.get("clean") is False)
    except (OSError,ValueError,UnicodeError) as exc:
        if args.action == "verification":
            from .verification_evidence import VerificationError
            if isinstance(exc, FileExistsError):
                message = "Challenge or publication already exists"
            elif isinstance(exc, VerificationError):
                message = str(exc)
            else:
                message = f"{args.operation} blocked while validating inputs, infrastructure or storage ({type(exc).__name__})"
            print("aet: " + message, file=sys.stderr)
        else:
            print(f"aet: {exc}",file=sys.stderr)
        return 2


if __name__=="__main__":
    raise SystemExit(main())
