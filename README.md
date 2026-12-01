# sentinel

**Kernel-level policy alerts for AI agents running in containers.** Point it at an agent container, give it a policy, and get a real-time alert the moment that container opens a file, starts a program, or connects to a host the policy doesn't allow.

Built with Rust and eBPF ([Aya](https://aya-rs.dev)). Linux only. **Early version (v0.2): alert-only.**

<!-- Put the 60-second demo recording (GIF or video) here. This is the most important line in the file. -->
![demo](docs/demo.gif)

## Why

AI agents are being given real access: files, shells, the network. Prompt-level defenses can be tricked, so a hijacked (or simply confused) agent may still read a secret or call a host nobody approved.

`sentinel` doesn't read prompts. It watches what the agent **actually does** at the kernel level, so it can't be talked out of what it sees. If the agent opens `/app/secrets/key.txt` or connects to an unknown host, you get an alert naming the exact action.

## What it does today

- Builds and runs an agent container, then tracks it **by cgroup** (the kernel's grouping for the container), so everything inside it is covered, including child processes
- Reports `execve`, `openat`, and `connect` events from the kernel (IPv4 and IPv6 destinations)
- Checks each event against a per-agent **YAML policy** (allowed files, programs, and destinations, plus optional deny rules)
- Prints an alert saying what happened and which rule it broke, and shows each distinct alert once
- Normalizes paths (`/usr/local/bin/../lib/x` becomes `/usr/local/lib/x`) before matching

## What it has been tested on

- A scripted demo agent with two allowed and two forbidden actions
- A real tool-calling agent using a local Ollama model (`llama3.2:3b`) with `read_file` and `http_get` tools, running in a Docker container. In my runs the model made a tool call to a host that was not in the policy, and sentinel flagged the connection. I have not yet reproduced a successful prompt injection against the small model, so I don't claim that result.

<!-- Update this section as you run more tests, with real results only. -->

## What it does *not* do (yet)

Please read this before relying on it.

- **It does not detect prompt injection.** The kernel can't see prompts. It sees the *effects*: unexpected files, programs, and connections.
- **Alert-only.** Events are reported after the action has happened. Kernel-level blocking (BPF LSM) is on the roadmap.
- **It cannot see attacks that stay within allowed behavior.** An agent allowed to call an API can still be tricked into misusing it.
- **One container at a time, resolved once at startup.** If the container restarts or is re-created, its cgroup changes and sentinel does not follow it yet.
- **Startup gap.** The container is already running when its cgroup is registered, so the demo Dockerfile waits 15 seconds before starting the agent. A proper "go" signal is planned.
- **Process-launch mode is temporarily disabled.** The earlier `sentinel -- <command>` mode (tracking a PID tree) is commented out during the move to cgroups and will be restored.
- **Network rules match IP and port.** Hosts behind CDNs or with changing addresses are hard to express. Hostname and CIDR rules are planned.
- **Path matching is lexical.** Symlinks are not resolved. Relative paths (such as `.`) are not judged, because events don't carry the working directory.
- **Failed exec attempts** (PATH searches by the agent's own subprocesses) can appear as extra exec events.
- **Requires cgroup v2, Docker, and root.** Linux servers only. No macOS or Windows. MicroVMs would need the sentinel running inside the guest.
- No GPU visibility, Kubernetes support, dashboard, or published overhead benchmark yet.

## Quick start

### Requirements

- Linux (tested on Ubuntu 24.04), kernel 5.15+ with BTF (`ls /sys/kernel/btf/vmlinux`) and cgroup v2 (`stat -fc %T /sys/fs/cgroup` prints `cgroup2fs`)
- Root access (loading eBPF programs needs it)
- Docker
- Rust stable and nightly (with `rust-src`), `bpf-linker`
- For the demo agent: [Ollama](https://ollama.com) running locally with a tool-capable model (`ollama pull llama3.2:3b`)

```bash
rustup install stable
rustup toolchain install nightly --component rust-src
cargo install bpf-linker
```

### Build

```bash
git clone https://github.com/<you>/sentinel
cd sentinel
cargo build --release
```

### Run the demo

The `demo/` folder contains a small agent, its Dockerfile, a policy, and fake data (`kb/faq.txt` and a fake `secrets/key.txt`). The agent runs in a container with `--network host` so it can reach Ollama on `127.0.0.1:11434`.

```bash
# Remove any leftover container from a previous run
sudo docker rm -f demo-agent

# Build the agent image, start the container, and watch it
sudo -E target/release/sentinel \
  --policy demo/policy.yaml \
  --build-dir demo --image demo-agent --name demo-agent
```

Add `--verbose` to also print allowed events. Press Ctrl-C to stop watching.

Expected: normal activity is silent, and anything outside `demo/policy.yaml` (for example a read of `/app/secrets/` or a connection to an unlisted host) produces an `ALERT` line.

### Usage

```
sentinel --policy <FILE> [--verbose] --build-dir <DIR> --image <NAME> --name <NAME>

  --policy <FILE>     Policy file (required)
  --verbose           Also print allowed events
  --build-dir <DIR>   Folder with a Dockerfile; sentinel builds and runs it
  --image <NAME>      Image name to build
  --name <NAME>       Container name
```

## Policy format

One policy per agent. Deny rules win over allow rules. Paths are the paths **as the container sees them**.

```yaml
agent: demo-agent-container

files:
  allow:
    - /app/ollama_agent.py          # no trailing slash = exact path
    - /app/kb/                      # trailing slash = anything inside this folder
    - /usr/local/lib/
    - /etc/resolv.conf
  deny:
    - /app/secrets/

programs:
  allow:
    - /usr/local/bin/python3

network:
  allow:
    - 127.0.0.1:11434               # Ollama
    - 127.0.0.53:53                 # local DNS
```

Matching rules:

- A folder rule must end with `/` and matches whole path components, so `/kb/` does not match `/kb-secrets/`.
- Paths are normalized first (`.` and `..` collapsed), so `/lib/../etc/shadow` is judged as `/etc/shadow`.
- Network rules are `ip:port` (IPv6 as `[addr]:port`).

Writing the allow list by hand is the hard part. A good starting point is to run the agent with `--verbose` and a permissive policy, then copy what you see into a draft. A real agent touches hundreds of runtime files, so an automatic **learn mode** is a planned feature.

## How it works

```
 agent container (and its children)     Linux kernel                     sentinel (Rust)
┌───────────────────────────────┐   ┌──────────────────────────────┐   ┌─────────────────────────┐
│ python3 ollama_agent.py       │──▶│ tracepoints:                 │──▶│ ring buffer reader      │
│  └─ opens, execs, connects    │   │  execve, openat, connect     │   │ policy check per event  │
└───────────────────────────────┘   │ each probe checks the        │   │ ALERT / verbose output  │
                                    │ caller's cgroup ID against   │   └─────────────────────────┘
                                    │ a map of tracked cgroups     │
                                    └──────────────────────────────┘
```

1. `sentinel` loads its eBPF programs and attaches the tracepoints.
2. It builds and starts the container with Docker, then reads the container's cgroup from `/proc/<pid>/cgroup` and takes the folder's inode, which is the cgroup ID the kernel reports.
3. It writes that ID into a kernel map. Probes drop events from any process whose cgroup isn't in the map, so the rest of the machine is never reported.
4. Events travel through a ring buffer to userspace, where each one is checked against the policy.

## Threat model (short version)

| In scope | Out of scope for now |
|---|---|
| An agent touching files, programs, or hosts outside its policy | Detecting the prompt injection itself |
| Spawning unexpected child programs (shell, curl) | Malicious actions inside allowed behavior |
| An audit trail of what the agent did | A root attacker who tampers with the sentinel |
| | Blocking (alert-only today) |

## Roadmap

- [x] Process, file, and network events from the kernel
- [x] YAML policy and alerts
- [x] Container scoping by cgroup
- [x] Path normalization
- [ ] Restore launch mode (`sentinel -- <command>`)
- [ ] Follow container restarts (re-resolve the cgroup)
- [ ] Hide failed exec attempts (`sys_exit_execve`)
- [ ] Ring buffer drop counter, cgroup ID in every event, JSON output
- [ ] Hostname and CIDR network rules
- [ ] Learn mode (suggest a policy from observed behavior)
- [ ] `--kill-on-alert`, then blocking via BPF LSM (observe, dry-run, enforce)
- [ ] Attach to existing containers and systemd services by name or label
- [ ] Kubernetes DaemonSet
- [ ] GPU visibility (CUDA uprobes) and overhead benchmarks

## Contributing and feedback

This is an early project. The most useful thing you can do is **tell me how you run AI agents** (containers, Kubernetes, systemd services) and what you'd want it to catch. Open an issue or reach out.

Security issues: please report them privately (see `SECURITY.md` once added).

## License

Dual MIT / Apache-2.0 for userspace code, GPL for the eBPF programs (required by the kernel for some helper functions). Check the `LICENSE-*` files in the repo.