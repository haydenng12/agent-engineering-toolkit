"""Explicit profiles and trusted composition-root adapter factories.

Project data can select names, never import code or provide commands.
No registry method executes a provider.
"""
from dataclasses import dataclass
from pathlib import Path
import re

from contracts.res import ContractError, parse_yaml
from .harness_contract import Auth, Mode, require_text
from .harness import Role

@dataclass(frozen=True)
class Profile:
    name: str
    adapter: str
    models: tuple[str,...]
    auth: Auth
    credential_ref: str | None
    roles: tuple[Role,...]
    mode: Mode

def identifier(value):
    if not isinstance(value,str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,63}",value):
        raise ContractError("Invalid profile or adapter identifier")
    return value

def parse_profiles(raw):
    data=parse_yaml(raw)
    if not isinstance(data,dict) or set(data)!={"version","profiles"} or type(data["version"]) is not int or data["version"]!=1:
        raise ContractError("Unsupported harness profile format")
    if not isinstance(data["profiles"],dict) or len(data["profiles"])>100:
        raise ContractError("Invalid profile collection")
    profiles={}
    for name,record in data["profiles"].items():
        identifier(name)
        if not isinstance(record,dict) or set(record)!={"adapter","models","auth","credential_ref","roles","mode"}:
            raise ContractError("Invalid profile fields")
        adapter=identifier(record["adapter"])
        models=record["models"]
        if not isinstance(models,list) or not 1<=len(models)<=100:
            raise ContractError("Invalid model allowlist")
        for model in models:
            require_text(model,"model")
        if len(set(models))!=len(models):
            raise ContractError("Duplicate models")
        try:
            auth=Auth(record["auth"])
            mode=Mode(record["mode"])
            roles=record["roles"]
            if not isinstance(roles,list) or not roles:
                raise ValueError("roles")
            roles=tuple(Role(r) for r in roles)
        except (ValueError,TypeError) as exc:
            raise ContractError("Invalid profile role, mode or authentication") from exc
        if len(set(roles))!=len(roles):
            raise ContractError("Duplicate roles")
        cred=record["credential_ref"]
        if auth is Auth.BROKER:
            identifier(cred)  # logical reference, never a key or environment value
        elif cred is not None:
            raise ContractError("Credential reference only valid for broker authentication")
        profiles[name]=Profile(name,adapter,tuple(models),auth,cred,roles,mode)
    return profiles

def load_profiles(path, project_root):
    """An explicit operator path; reject repository-owned or symlinked files."""
    path=Path(path)
    root=Path(project_root).resolve()
    absolute=path.absolute()
    if any(p.is_symlink() or (hasattr(p,"is_junction") and p.is_junction()) for p in (absolute,*absolute.parents)):
        raise ContractError("Symlinked profile path")
    resolved=path.resolve(strict=True)
    if resolved.is_relative_to(root) or not resolved.is_file():
        raise ContractError("Profiles must be outside the project checkout")
    with resolved.open("rb") as f:
        return parse_profiles(f.read(256*1024+1))

class Registry:
    def __init__(self, profiles, factories=None):
        self._profiles=dict(profiles)
        self._factories=dict(factories or {})
        for name,factory in self._factories.items():
            identifier(name)
            if not callable(factory):
                raise ContractError("Invalid trusted adapter factory")

    def select(self,name,role,model,mode):
        profile=self._profiles.get(name)
        if profile is None:
            raise ContractError("Unknown harness profile")
        if not isinstance(role,Role) or role not in profile.roles or model not in profile.models or mode is not profile.mode:
            raise ContractError("Profile does not permit requested role, model or mode")
        return profile

    def describe(self):
        return [{"profile":p.name,"adapter":p.adapter,"models":list(p.models),
                 "roles":[r.value for r in p.roles],"mode":p.mode.value,"auth":p.auth.value,
                 "adapter_registered":p.adapter in self._factories}
                for p in sorted(self._profiles.values(),key=lambda p:p.name)]

    def factory(self,profile):
        if profile!=self._profiles.get(profile.name):
            raise ContractError("Unregistered profile")
        if profile.adapter not in self._factories:
            raise ContractError("No trusted adapter installed")
        return self._factories[profile.adapter]
