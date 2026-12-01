use aya::{programs::TracePoint,  maps::{HashMap as BpfHashMap, RingBuf, MapData}};
use std::os::unix::ffi::OsStrExt;
use std::{ffi::CString, os::fd::AsRawFd, time::Duration};
use anyhow::Context;
use std::fs::File;
mod policy;
mod helpers;
mod docker;
use crate::policy::{Policy, Verdict};
use crate::docker::{build_and_run, cgroup_id_of};
#[rustfmt::skip]
use log::{debug};
use tokio::{io::unix::AsyncFd, signal};
use clap::Parser;
use nix::{
    sys::wait::waitpid,
    unistd::{fork, pipe, ForkResult},
};
use std::collections::HashSet;


#[derive(Parser)]
struct Sentinel {
    #[arg(long)]
    policy:String,

    #[arg(long)]
    verbose:bool,

    #[arg(long, requires_all = ["image", "name"])]
    build_dir: Option<String>,
    #[arg(long)]
    image: Option<String>,
    #[arg(long)]
    name: Option<String>,

    #[arg(last = true, required_unless_present = "build_dir")]
    command: Vec<String>,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();
    
    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/sentinel"
    )))?;

    let mut tracked_cg: BpfHashMap<_, u64, u8> =
    BpfHashMap::try_from(ebpf.take_map("TRACKED_CGROUPS").context("no TRACKED")?)?;
    let ring = RingBuf::try_from(ebpf.take_map("EVENTS").expect("EVENTS maps not found"))?;
    let args = Sentinel::parse();
    let policy = policy::Policy::load(&args.policy)?;
    
    attach_tp(&mut ebpf, "sys_enter_execve", "syscalls", "sys_enter_execve")?;
    attach_tp(&mut ebpf, "sys_enter_openat", "syscalls", "sys_enter_openat")?;
    attach_tp(&mut ebpf, "sys_enter_connect", "syscalls", "sys_enter_connect")?;
    if let Some(dir) = &args.build_dir {
        let image = args.image.as_deref().unwrap();
        let name = args.name.as_deref().unwrap();
        let container_id = build_and_run(dir, image, name).await?;
        let cgroup_id = cgroup_id_of(&container_id).await?;
        tracked_cg.insert(cgroup_id, 1u8, 0)?;
        println!("started container {name} ({container_id}), cgroup {cgroup_id}");
        spawn_reader(ring, policy, args.verbose)?;
        println!("Watching container {name}. Ctrl-C to stop.");
        signal::ctrl_c().await?;
        println!("Exiting...");
        return Ok(());
    }

    let verbose = args.verbose;

    Ok(())
}

fn attach_tp(ebpf: &mut aya::Ebpf, prog: &str, category: &str, name: &str) -> anyhow::Result<()> {
    let p: &mut TracePoint = ebpf
        .program_mut(prog)
        .with_context(|| format!("program {prog} not found"))?
        .try_into()?;
    p.load()?;
    p.attach(category, name)?;
    Ok(())
}

fn spawn_reader(ring: RingBuf<MapData>, policy: Policy, verbose: bool) -> anyhow::Result<()> {
    let mut async_ring = AsyncFd::new(ring)?;
    tokio::spawn(async move {
        let mut seen = HashSet::new();
        loop {
            let mut guard = match async_ring.readable_mut().await {
                Ok(g) => g,
                Err(e) => {
                    eprintln!("ringbuffer error: {e}");
                    break;
                }
            };
            let ring = guard.get_inner_mut();
            while let Some(item) = ring.next() {
                if item.len() < core::mem::size_of::<u32>() {
                    continue;
                }
                let kind = u32::from_ne_bytes([item[0], item[1], item[2], item[3]]);
                let result = match kind {
                    1 => helpers::execve_tracing(&item, &policy),
                    2 => helpers::openat_tracing(&item, &policy),
                    3 => helpers::connect_tracing(&item, &policy),
                    _ => None,
                };
                if let Some((line, verdict)) = result {
                    match verdict {
                        Verdict::Violation(why) => {
                            if seen.insert(why.clone()) {
                                println!("ALERT {why}   [{line}]");
                            }
                        }
                        Verdict::Allowed => {
                            if verbose {
                                println!("{line}");
                            }
                        }
                    }
                }
            }
            guard.clear_ready();
        }
    });
    Ok(())
}