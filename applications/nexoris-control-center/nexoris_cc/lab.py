"""Isolated cybersecurity lab: vulnerable applications in disposable containers.

Isolation model (rootless Podman by default; Docker is supported for users who
choose it):

* every lab container joins one network, ``nexoris-lab``, created **internal**:
  no default route, no NAT, so containers cannot reach the internet, the host's
  LAN or anything outside the lab. Its bridge is named ``nxlab0``, which the
  host firewall (config/security/nftables) also confines to itself;
* published ports are bound to **127.0.0.1** only: the lab is reachable from
  this computer, never from the network it is attached to;
* images are pinned by digest, so a deployment is reproducible and a
  compromised tag cannot swap the application;
* ``reset`` removes containers and volumes and recreates them from the pinned
  images; snapshots are committed images plus exported volumes, with hashes.

Commands are argv lists built from the lab definitions (root-owned YAML under
/usr/share/nexoris/lab) and fixed strings. User input reaches a command line only
as a snapshot name, validated against a strict pattern.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from nexoris_cc import paths

NETWORK = "nexoris-lab"
BRIDGE = "nxlab0"
SUBNET = "10.89.64.0/24"
LABEL = "org.nexoris.lab"
PREFIX = "nxlab"
PROBE_IMAGE = "docker.io/library/busybox:1.37@sha256:"          # completed from the probe definition
SNAPSHOT_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,39}$")
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,30}$")
DIGEST_REF_RE = re.compile(r"^[a-z0-9.-]+(?::\d+)?/[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$")
LOCAL_REF_RE = re.compile(r"^localhost/nexoris-lab/[a-z0-9-]+:[A-Za-z0-9._-]+$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
SYSTEM_LAB_DIR = Path("/usr/share/nexoris/lab")
_REPO_LAB_DIR = Path(__file__).resolve().parents[3] / "containers" / "lab"


class LabError(RuntimeError):
    pass


# --- definitions ---------------------------------------------------------------
@dataclass(frozen=True)
class Port:
    name: str
    container: int
    host: int
    url_path: str | None = None          # set for HTTP endpoints shown to the user

    @property
    def url(self) -> str | None:
        return f"http://127.0.0.1:{self.host}{self.url_path}" if self.url_path is not None else None


@dataclass(frozen=True)
class Service:
    name: str
    image: str                           # registry ref pinned by digest, or a local build tag
    env: dict = field(default_factory=dict)
    ports: tuple[Port, ...] = ()
    volumes: dict = field(default_factory=dict)        # volume name -> mount path
    command: tuple[str, ...] = ()
    memory: str | None = None
    health_http: str | None = None       # path checked on the first HTTP port
    health_tcp: int | None = None        # container port checked through its host port
    build: str | None = None             # build context (directory under the lab dir)
    health_exec: tuple[str, ...] = ()    # command run inside the container; exit 0 = ready


@dataclass(frozen=True)
class LabApp:
    id: str
    name: str
    category: str
    description: str
    upstream: str
    licence: str
    version: str
    warning: str
    credentials: str
    services: tuple[Service, ...]
    exercises: tuple[str, ...] = ()
    start_timeout: int = 180
    snapshots: bool = True               # False when the application resets its own data at start
    snapshot_note: str = ""
    shell: str | None = None             # service whose interactive shell `nexoris-lab shell` opens

    def container(self, service: Service | str) -> str:
        return f"{PREFIX}-{self.id}-{service if isinstance(service, str) else service.name}"

    def volume(self, name: str) -> str:
        return f"{PREFIX}-{self.id}-{name}"

    @property
    def ports(self) -> list[Port]:
        return [p for s in self.services for p in s.ports]

    @property
    def urls(self) -> list[tuple[str, str]]:
        return [(p.name, p.url) for p in self.ports if p.url]

    @property
    def needs_build(self) -> bool:
        return any(s.build for s in self.services)


def lab_dir() -> Path:
    override = os.environ.get("NEXORIS_LAB_DIR")
    if override:
        return Path(override)
    return SYSTEM_LAB_DIR if SYSTEM_LAB_DIR.is_dir() else _REPO_LAB_DIR


def _int(value, what: str, lo: int, hi: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not lo <= value <= hi:
        raise LabError(f"{what}: expected an integer {lo}–{hi}, got {value!r}")
    return value


def _service(app_id: str, raw: dict, base: Path) -> Service:
    name = raw.get("name", "")
    if not ID_RE.match(str(name)):
        raise LabError(f"{app_id}: bad service name {name!r}")
    build = raw.get("build")
    image = str(raw.get("image", ""))
    if build:
        if not LOCAL_REF_RE.match(image):
            raise LabError(f"{app_id}/{name}: a built image must be tagged localhost/nexoris-lab/<name>:<version>")
        ctx = (base / build).resolve()
        if base.resolve() not in ctx.parents or not (ctx / "Containerfile").is_file():
            raise LabError(f"{app_id}/{name}: build context {build!r} has no Containerfile")
    elif not DIGEST_REF_RE.match(image):
        raise LabError(f"{app_id}/{name}: image must be pinned by digest (…@sha256:…), got {image!r}")
    ports = []
    for p in raw.get("ports", []):
        url_path = p.get("http")
        if url_path is not None and not str(url_path).startswith("/"):
            raise LabError(f"{app_id}/{name}: http path must start with /")
        ports.append(Port(str(p["name"]), _int(p["container"], "container port", 1, 65535),
                          _int(p["host"], "host port", 1024, 65535), url_path))
    env = {str(k): str(v) for k, v in (raw.get("env") or {}).items()}
    for k in env:
        if not ENV_KEY_RE.match(k):
            raise LabError(f"{app_id}/{name}: bad environment variable name {k!r}")
    volumes = {}
    for vname, mount in (raw.get("volumes") or {}).items():
        if not ID_RE.match(str(vname)) or not str(mount).startswith("/"):
            raise LabError(f"{app_id}/{name}: bad volume {vname!r}: {mount!r}")
        volumes[str(vname)] = str(mount)
    health = raw.get("health") or {}
    memory = raw.get("memory")
    if memory is not None and not re.fullmatch(r"\d+[mg]", str(memory)):
        raise LabError(f"{app_id}/{name}: memory must look like 512m or 2g")
    command = tuple(str(c) for c in raw.get("command", []))
    health_exec = tuple(str(c) for c in health.get("exec", []))
    return Service(name, image, env, tuple(ports), volumes, command, memory, health.get("http"),
                   health.get("tcp"), str(build) if build else None, health_exec)


def load_apps(base: Path | None = None) -> dict[str, LabApp]:
    base = base or lab_dir()
    apps: dict[str, LabApp] = {}
    seen_ports: dict[int, str] = {}
    for f in sorted((base / "apps").glob("*.yaml")):
        raw = yaml.safe_load(f.read_text())
        app_id = str(raw.get("id", ""))
        if not ID_RE.match(app_id) or app_id in apps:
            raise LabError(f"{f.name}: bad or duplicate lab id {app_id!r}")
        services = tuple(_service(app_id, s, base) for s in raw.get("services", []))
        if not services:
            raise LabError(f"{app_id}: no services")
        app = LabApp(app_id, raw["name"], raw.get("category", "web"), raw.get("description", "").strip(),
                     raw.get("upstream", ""), raw.get("licence", ""), str(raw.get("version", "")),
                     raw.get("warning", "").strip(), raw.get("credentials", "").strip(), services,
                     tuple(raw.get("exercises", [])), int(raw.get("start_timeout", 180)),
                     bool(raw.get("snapshots", True)), str(raw.get("snapshot_note", "")).strip(),
                     raw.get("shell"))
        if app.shell is not None and app.shell not in {s.name for s in services}:
            raise LabError(f"{app_id}: shell service {app.shell!r} is not defined")
        for p in app.ports:
            if p.host in seen_ports:
                raise LabError(f"{app_id}: host port {p.host} already used by {seen_ports[p.host]}")
            seen_ports[p.host] = app_id
        apps[app_id] = app
    return apps


def probe_image(base: Path | None = None) -> str:
    raw = yaml.safe_load(((base or lab_dir()) / "probe.yaml").read_text())
    image = str(raw["image"])
    if not DIGEST_REF_RE.match(image):
        raise LabError("the isolation probe image must be pinned by digest")
    return image


# --- engine --------------------------------------------------------------------
@dataclass
class Result:
    code: int
    out: str
    err: str


class Engine:
    """Thin argv-only wrapper around the podman (default) or docker CLI."""

    def __init__(self, name: str | None = None, runner=None):
        self.name = name or os.environ.get("NEXORIS_LAB_ENGINE", "podman")
        if self.name not in ("podman", "docker"):
            raise LabError(f"unsupported container engine {self.name!r}")
        self._runner = runner or self._subprocess
        self._cgroup_v2: bool | None = None

    @property
    def available(self) -> bool:
        return shutil.which(self.name) is not None

    @staticmethod
    def _subprocess(argv: list[str], timeout: float, stdin: bytes | None) -> Result:
        try:
            p = subprocess.run(argv, capture_output=True, timeout=timeout, input=stdin)
        except FileNotFoundError:
            raise LabError(f"{argv[0]} is not installed") from None
        except subprocess.TimeoutExpired:
            raise LabError(f"{' '.join(argv[:3])} timed out after {int(timeout)} s") from None
        return Result(p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace"))

    def run(self, *args: str, timeout: float = 120, check: bool = True, stdin: bytes | None = None) -> Result:
        argv = [self.name, *args]
        res = self._runner(argv, timeout, stdin)
        if check and res.code != 0:
            msg = (res.err.strip() or res.out.strip()).splitlines()
            raise LabError(f"{self.name} {args[0]} failed: {msg[-1] if msg else f'exit {res.code}'}")
        return res

    def cgroup_v2(self) -> bool:
        if self._cgroup_v2 is None:
            fmt = "{{.Host.CgroupsVersion}}" if self.name == "podman" else "{{.CgroupVersion}}"
            res = self.run("info", "--format", fmt, check=False, timeout=60)
            self._cgroup_v2 = res.code == 0 and res.out.strip() in ("v2", "2")
        return self._cgroup_v2

    # network
    def network_info(self) -> dict | None:
        res = self.run("network", "inspect", NETWORK, check=False, timeout=30)
        if res.code != 0:
            return None
        data = json.loads(res.out)
        return data[0] if isinstance(data, list) else data

    @staticmethod
    def network_is_internal(info: dict) -> bool:
        return bool(info.get("internal", info.get("Internal", False)))

    def ensure_network(self) -> dict:
        info = self.network_info()
        if info is None:
            if self.name == "podman":
                self.run("network", "create", "--internal", "--interface-name", BRIDGE, "--subnet", SUBNET,
                         "--label", f"{LABEL}=1", NETWORK)
            else:
                self.run("network", "create", "--internal", "--subnet", SUBNET, "--label", f"{LABEL}=1",
                         "-o", f"com.docker.network.bridge.name={BRIDGE}", NETWORK)
            info = self.network_info()
        if info is None or not self.network_is_internal(info):
            raise LabError(f"the network {NETWORK!r} exists but is not internal; NEXORIS refuses to use it. "
                           f"Remove it ({self.name} network rm {NETWORK}) and try again")
        return info

    # containers
    def containers(self, app_id: str | None = None) -> list[dict]:
        flt = f"label={LABEL}.app={app_id}" if app_id else f"label={LABEL}.app"
        res = self.run("ps", "-a", "--filter", flt, "--format", "json", timeout=60)
        text = res.out.strip()
        if not text:
            return []
        if text.startswith("["):
            return json.loads(text)
        return [json.loads(line) for line in text.splitlines() if line.strip()]   # docker: one per line

    def inspect(self, name: str) -> dict | None:
        res = self.run("container", "inspect", name, check=False, timeout=30)
        if res.code != 0:
            return None
        data = json.loads(res.out)
        return data[0] if data else None

    def image_present(self, ref: str) -> bool:
        return self.run("image", "inspect", ref, check=False, timeout=30).code == 0


def _state(c: dict) -> str:
    state = c.get("State", "")
    if isinstance(state, dict):
        state = state.get("Status", "")
    return str(state).lower()


def _name(c: dict) -> str:
    names = c.get("Names", c.get("Name", ""))
    if isinstance(names, list):
        names = names[0] if names else ""
    return str(names).lstrip("/")


# --- operations ----------------------------------------------------------------
@dataclass
class AppStatus:
    app: LabApp
    state: str                    # absent | stopped | running | partial
    containers: dict[str, str]    # container name -> state
    images_present: bool


class Lab:
    def __init__(self, engine: Engine | None = None, apps: dict[str, LabApp] | None = None,
                 base: Path | None = None, log=None):
        self.base = base or lab_dir()
        self.engine = engine or Engine()
        self.apps = apps if apps is not None else load_apps(self.base)
        self.log = log or (lambda message: None)

    def app(self, app_id: str) -> LabApp:
        if app_id not in self.apps:
            raise LabError(f"unknown lab {app_id!r}; known: {', '.join(sorted(self.apps))}")
        return self.apps[app_id]

    # status
    def status(self, app_id: str) -> AppStatus:
        app = self.app(app_id)
        found = {_name(c): _state(c) for c in self.engine.containers(app.id)}
        wanted = [app.container(s) for s in app.services]
        states = {n: found.get(n, "absent") for n in wanted}
        running = sum(s == "running" for s in states.values())
        if all(s == "absent" for s in states.values()):
            overall = "absent"
        elif running == len(wanted):
            overall = "running"
        elif running == 0:
            overall = "stopped"
        else:
            overall = "partial"
        present = all(self.engine.image_present(s.image) for s in app.services)
        return AppStatus(app, overall, states, present)

    # images
    def pull(self, app_id: str) -> None:
        app = self.app(app_id)
        for s in app.services:
            if self.engine.image_present(s.image):
                continue
            if s.build:
                ctx = self.base / s.build
                self.log(f"building {s.image} from {ctx}")
                self.engine.run("build", "--pull=missing", "-t", s.image, "-f", str(ctx / "Containerfile"), str(ctx),
                                timeout=3600)
            else:
                self.log(f"pulling {s.image}")
                self.engine.run("pull", s.image, timeout=3600)

    # lifecycle
    def _port_free(self, port: int) -> bool:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind(("127.0.0.1", port))
            except OSError:
                return False
        return True

    def run_args(self, app: LabApp, s: Service, image: str | None = None) -> list[str]:
        args = ["run", "-d", "--name", app.container(s), "--hostname", s.name,
                "--network", NETWORK, "--network-alias", s.name,
                "--label", f"{LABEL}.app={app.id}", "--label", f"{LABEL}.service={s.name}",
                "--security-opt", "no-new-privileges"]
        for p in s.ports:
            args += ["-p", f"127.0.0.1:{p.host}:{p.container}"]
        for k, v in s.env.items():
            args += ["-e", f"{k}={v}"]
        for vname, mount in s.volumes.items():
            args += ["-v", f"{app.volume(vname)}:{mount}"]
        if s.memory and self.engine.cgroup_v2():
            args += ["--memory", s.memory]
        args.append(image or s.image)
        args += list(s.command)
        return args

    def up(self, app_id: str, images: dict[str, str] | None = None) -> AppStatus:
        """Create and start the lab (pulling or building images first)."""
        app = self.app(app_id)
        st = self.status(app_id)
        if st.state == "running":
            return st
        if st.state in ("stopped", "partial"):
            return self.start(app_id)
        for p in app.ports:
            if not self._port_free(p.host):
                raise LabError(f"port 127.0.0.1:{p.host} ({p.name}) is already in use; stop what uses it first")
        if images is None:
            self.pull(app_id)
        self.engine.ensure_network()
        for s in app.services:
            self.log(f"starting {app.container(s)}")
            self.engine.run(*self.run_args(app, s, (images or {}).get(s.name)), timeout=300)
        return self.status(app_id)

    def start(self, app_id: str) -> AppStatus:
        app = self.app(app_id)
        self.engine.ensure_network()
        self.engine.run("start", *[app.container(s) for s in app.services], timeout=300)
        return self.status(app_id)

    def stop(self, app_id: str) -> AppStatus:
        app = self.app(app_id)
        names = [n for n, state in self.status(app_id).containers.items() if state != "absent"]
        if names:
            self.engine.run("stop", "-t", "10", *names, timeout=180)
        return self.status(app_id)

    def remove(self, app_id: str, volumes: bool = True) -> None:
        """Delete the lab's containers (and, by default, its data volumes). Images are kept."""
        app = self.app(app_id)
        names = [app.container(s) for s in app.services]
        self.engine.run("rm", "-f", "-t", "5", *names, timeout=180, check=False)
        if volumes:
            vols = [app.volume(v) for s in app.services for v in s.volumes]
            if vols:
                self.engine.run("volume", "rm", "-f", *vols, timeout=120, check=False)

    def reset(self, app_id: str) -> AppStatus:
        """Back to the pristine state: remove containers and data, recreate from the pinned images."""
        self.remove(app_id, volumes=True)
        return self.up(app_id)

    # health
    def wait_ready(self, app_id: str, timeout: float | None = None,
                   interval: float = 2.0) -> list[tuple[str, bool, str]]:
        app = self.app(app_id)
        deadline = time.monotonic() + (timeout if timeout is not None else app.start_timeout)
        while True:
            checks = self.health(app_id)
            crashed = any(d == "exited" for _n, _ok, d in checks)
            if all(ok for _n, ok, _d in checks) or crashed or time.monotonic() >= deadline:
                return checks
            time.sleep(interval)

    def health(self, app_id: str) -> list[tuple[str, bool, str]]:
        app = self.app(app_id)
        states = self.status(app_id).containers
        out = []
        for s in app.services:
            if s.health_http is not None:
                port = next((p for p in s.ports if p.url_path is not None), None)
                if port is None:
                    continue
                url = f"http://127.0.0.1:{port.host}{s.health_http}"
                try:
                    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                    with opener.open(url, timeout=5) as resp:
                        out.append((f"{s.name} {url}", 200 <= resp.status < 400, f"HTTP {resp.status}"))
                except urllib.error.HTTPError as exc:
                    out.append((f"{s.name} {url}", False, f"HTTP {exc.code}"))
                except (OSError, ValueError) as exc:
                    out.append((f"{s.name} {url}", False, str(getattr(exc, "reason", exc))))
            elif s.health_exec:
                state = states.get(app.container(s), "absent")
                if state != "running":
                    out.append((f"{s.name} ready check", False, state))
                    continue
                r = self.engine.run("exec", app.container(s), *s.health_exec, timeout=30, check=False)
                out.append((f"{s.name} ready check", r.code == 0, "ready" if r.code == 0 else "not ready yet"))
            elif s.health_tcp is not None:
                port = next((p for p in s.ports if p.container == s.health_tcp), None)
                if port is None:
                    continue
                try:
                    with socket.create_connection(("127.0.0.1", port.host), timeout=3):
                        out.append((f"{s.name} tcp/{port.host}", True, "open"))
                except OSError as exc:
                    out.append((f"{s.name} tcp/{port.host}", False, str(exc)))
            else:
                state = states.get(app.container(s), "absent")
                out.append((f"{s.name} container", state == "running", state))
        return out

    # snapshots
    def snapshot_dir(self, app_id: str, name: str | None = None) -> Path:
        base = paths.data_dir() / "lab" / "snapshots" / self.app(app_id).id
        if name is not None:
            if not SNAPSHOT_RE.match(name):
                raise LabError("snapshot names use lower-case letters, digits, '.', '_' and '-' (max 40)")
            base = base / name
        return base

    def snapshots(self, app_id: str) -> list[dict]:
        base = self.snapshot_dir(app_id)
        out = []
        for f in sorted(base.glob("*/manifest.json")):
            try:
                out.append(json.loads(f.read_text()))
            except (OSError, ValueError):
                continue
        return out

    def snapshot(self, app_id: str, name: str) -> dict:
        """Commit every container to a local image and export every data volume (with hashes)."""
        app = self.app(app_id)
        if not app.snapshots:
            raise LabError(f"{app.name} does not support snapshots. {app.snapshot_note}".strip())
        target = self.snapshot_dir(app_id, name)
        if target.exists():
            raise LabError(f"snapshot {name!r} already exists")
        st = self.status(app_id)
        if st.state == "absent":
            raise LabError(f"{app.name} is not deployed")
        target.mkdir(parents=True, mode=0o700)
        manifest = {"app": app.id, "name": name, "version": app.version, "engine": self.engine.name,
                    "created": datetime.now(timezone.utc).isoformat(timespec="seconds"), "images": {}, "volumes": {}}
        try:
            for s in app.services:
                ref = f"localhost/nexoris-lab/{app.id}-{s.name}:snap-{name}"
                self.log(f"committing {app.container(s)} → {ref}")
                self.engine.run("commit", app.container(s), ref, timeout=1800)
                image_id = self.engine.run("image", "inspect", ref, "--format", "{{.Id}}", timeout=60).out.strip()
                manifest["images"][s.name] = {"ref": ref, "id": image_id}
                for vname in s.volumes:
                    tar = target / f"{vname}.tar"
                    self.log(f"exporting volume {app.volume(vname)}")
                    self._export_volume(app.volume(vname), tar)
                    manifest["volumes"][vname] = {"file": tar.name, "sha256": _sha256(tar),
                                                  "bytes": tar.stat().st_size}
        except Exception:
            shutil.rmtree(target, ignore_errors=True)
            raise
        (target / "manifest.json").write_text(json.dumps(manifest, indent=2))
        return manifest

    def _export_volume(self, volume: str, tar: Path) -> None:
        if self.engine.name == "podman":
            self.engine.run("volume", "export", "-o", str(tar), volume, timeout=1800)
        else:   # docker has no volume export: tar it from a throw-away container without network
            res = self.engine.run("run", "--rm", "--network", "none", "-v", f"{volume}:/v:ro", probe_image(self.base),
                                  "tar", "-C", "/v", "-cf", "-", ".", timeout=1800)
            tar.write_bytes(res.out.encode("latin-1"))
        os.chmod(tar, 0o600)

    def _import_volume(self, volume: str, tar: Path) -> None:
        self.engine.run("volume", "create", "--label", f"{LABEL}.app=restore", volume, timeout=60, check=False)
        if self.engine.name == "podman":
            self.engine.run("volume", "import", volume, str(tar), timeout=1800)
        else:
            self.engine.run("run", "--rm", "-i", "--network", "none", "-v", f"{volume}:/v", probe_image(self.base),
                            "tar", "-C", "/v", "-xf", "-", timeout=1800, stdin=tar.read_bytes())

    def restore(self, app_id: str, name: str) -> AppStatus:
        """Replace the lab's containers and data with a snapshot (hashes are verified first)."""
        app = self.app(app_id)
        target = self.snapshot_dir(app_id, name)
        try:
            manifest = json.loads((target / "manifest.json").read_text())
        except (OSError, ValueError):
            raise LabError(f"no snapshot {name!r} for {app.name}") from None
        for vname, meta in manifest["volumes"].items():
            tar = target / meta["file"]
            if not tar.is_file() or _sha256(tar) != meta["sha256"]:
                raise LabError(f"snapshot {name!r}: volume archive {meta['file']} is missing or altered")
        for sname, meta in manifest["images"].items():
            if not self.engine.image_present(meta["ref"]):
                raise LabError(f"snapshot {name!r}: image {meta['ref']} is missing")
        self.remove(app_id, volumes=True)
        for vname, meta in manifest["volumes"].items():
            self.log(f"importing volume {app.volume(vname)}")
            self._import_volume(app.volume(vname), target / meta["file"])
        return self.up(app_id, images={s: m["ref"] for s, m in manifest["images"].items()})

    def delete_snapshot(self, app_id: str, name: str) -> None:
        target = self.snapshot_dir(app_id, name)
        try:
            manifest = json.loads((target / "manifest.json").read_text())
            for meta in manifest.get("images", {}).values():
                if LOCAL_REF_RE.match(meta["ref"]):
                    self.engine.run("rmi", meta["ref"], check=False, timeout=120)
        except (OSError, ValueError):
            pass
        shutil.rmtree(target, ignore_errors=True)

    # isolation
    def verify_isolation(self) -> list[tuple[str, bool, str]]:
        """Check the network definition, published addresses and, from inside the lab, egress."""
        checks: list[tuple[str, bool, str]] = []
        info = self.engine.network_info()
        if info is None:
            return [("lab network exists", False, f"{NETWORK} has not been created yet (deploy a lab first)")]
        checks.append(("lab network is internal (no route out)", self.engine.network_is_internal(info),
                       "internal" if self.engine.network_is_internal(info) else "NOT internal"))
        iface = info.get("network_interface") or (info.get("Options") or {}).get("com.docker.network.bridge.name", "")
        checks.append((f"bridge interface is {BRIDGE}", iface == BRIDGE, iface or "unknown"))
        exposed = []
        for c in self.engine.containers():
            data = self.engine.inspect(_name(c)) or {}
            for bindings in ((data.get("HostConfig") or {}).get("PortBindings") or {}).values():
                for b in bindings or []:
                    host_ip = b.get("HostIp") or "0.0.0.0"
                    try:
                        loopback = ipaddress.ip_address(host_ip).is_loopback
                    except ValueError:
                        loopback = False
                    if not loopback:
                        exposed.append(f"{_name(c)} → {host_ip}:{b.get('HostPort')}")
        checks.append(("published ports bound to 127.0.0.1 only", not exposed,
                       ", ".join(exposed) if exposed else "all lab ports are loopback-only"))
        image = probe_image(self.base)
        if not self.engine.image_present(image):
            self.engine.run("pull", image, timeout=600)
        marks = self.probe(NETWORK, image)
        checks.append(("lab cannot reach this computer's LAN address", marks.get("HOST") == "blocked",
                       marks.get("HOST", "probe failed")))
        checks.append(("no internet access from the lab (IPv4)", marks.get("EGRESS") == "blocked",
                       marks.get("EGRESS", marks.get("ERROR", "probe failed"))))
        checks.append(("no internet access from the lab (IPv6)", marks.get("EGRESS6") == "blocked",
                       marks.get("EGRESS6", "probe failed")))
        checks.append(("no outside DNS resolution from the lab", marks.get("DNS") == "blocked",
                       marks.get("DNS", "probe failed")))
        checks.append(("no default route inside the lab", marks.get("ROUTE") == "none", marks.get("ROUTE", "?")))
        return checks

    def probe(self, network: str, image: str | None = None) -> dict[str, str]:
        """Run the fixed reachability probe in a throw-away container on ``network``.

        A temporary HTTP listener on this computer's primary LAN address tells whether
        the network can reach the host (and through it, the network the host is on).
        On an ordinary container network the listener answers; on the lab it must not.
        Results: KEY=open|blocked for HOST, EGRESS, EGRESS6, DNS; ROUTE=default|none.
        """
        image = image or probe_image(self.base)
        lan_ip = _primary_ip()
        server = None
        host_url = ""
        if lan_ip:
            import http.server
            import threading

            class _H(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    self.send_response(204)
                    self.end_headers()

                def log_message(self, *a):
                    pass
            try:
                server = http.server.HTTPServer((lan_ip, 0), _H)
                threading.Thread(target=server.serve_forever, daemon=True).start()
                port = server.server_address[1]
                # Rootless Podman reaches the host through host.containers.internal (pasta maps it to the
                # host's address); Docker and rootful networks reach the LAN address directly.
                host_url = f"http://host.containers.internal:{port}/ http://{lan_ip}:{port}/"
            except OSError:
                server = None
        script = ("wget -q -T 4 -O /dev/null http://1.1.1.1/ 2>/dev/null && echo EGRESS=open || echo EGRESS=blocked; "
                  "wget -q -T 4 -O /dev/null http://[2606:4700:4700::1111]/ 2>/dev/null && echo EGRESS6=open "
                  "|| echo EGRESS6=blocked; "
                  "nslookup -timeout=3 example.com >/dev/null 2>&1 && echo DNS=open || echo DNS=blocked; "
                  "ip route | grep -q '^default' && echo ROUTE=default || echo ROUTE=none")
        if host_url:
            script += ("; h=blocked; for u in " + host_url + "; do wget -q -T 4 -O /dev/null $u 2>/dev/null "
                       "&& h=open; done; echo HOST=$h")
        try:
            res = self.engine.run("run", "--rm", "--network", network, "--label", f"{LABEL}.probe=1", image,
                                  "sh", "-c", script, timeout=120, check=False)
        finally:
            if server is not None:
                server.shutdown()
                server.server_close()
        marks = dict(line.split("=", 1) for line in res.out.split() if "=" in line)
        if not host_url:
            marks["HOST"] = "untested (no LAN address)"
        if res.code != 0 and not marks:
            marks["ERROR"] = (res.err.strip().splitlines() or ["probe failed"])[-1]
        return marks


def _primary_ip() -> str | None:
    """Source address of the default route (no packet is sent)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        try:
            sock.connect(("192.0.2.1", 9))
            ip = sock.getsockname()[0]
        except OSError:
            return None
    return None if ipaddress.ip_address(ip).is_loopback else ip


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# --- practice projects -------------------------------------------------------------
def create_practice_project(db, app_id: str, apps: dict[str, LabApp] | None = None) -> int:
    """A Pentest project whose scope is this computer's loopback, for practising on a lab app."""
    apps = apps if apps is not None else load_apps()
    app = apps[app_id]
    ports = ", ".join(f"{p.host}/tcp ({p.name})" for p in app.ports)
    pid = db.create_project(
        f"Lab practice — {app.name}", "pentest", client="NEXORIS lab (local)",
        description=(f"Practice against the {app.name} lab container on this computer. "
                     f"Ports: {ports}.\n\n{app.description}"),
        authorization_ref="NEXORIS-LAB-LOCAL", authorized_by=os.environ.get("USER", "") or "local user")
    db.add_scope(pid, "127.0.0.1", note=f"{app.name} lab ({ports})")
    db.log("lab.practice_project", app.id, project_id=pid)
    return pid
