use clap::Parser;
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_store::{migrate_store, PostgresStore, SqliteStore};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "spidertrond",
    version = spidertron_core::build_info::VERSION,
    about = "Spidertron local attack proxy node daemon"
)]
struct Args {
    /// Print build version, compile timestamp (UTC), and source commit then exit
    #[arg(long, default_value_t = false)]
    about: bool,

    /// Control HTTP/WS API bind address (localhost by default)
    #[arg(long, env = "SPIDERTRON_API_ADDR", default_value = "127.0.0.1:8443")]
    api_addr: String,

    /// MITM HTTP/HTTPS/WS proxy bind address
    #[arg(long, env = "SPIDERTRON_PROXY_ADDR", default_value = "127.0.0.1:8080")]
    proxy_addr: String,

    /// SQLite database path (defaults to ~/.spidertron/spidertron.db)
    #[arg(long, env = "SPIDERTRON_DB")]
    db: Option<PathBuf>,

    /// PostgreSQL connection URL (e.g. postgres://user:pass@localhost/spidertron) to use instead of SQLite
    #[arg(long, env = "SPIDERTRON_DATABASE_URL")]
    database_url: Option<String>,

    /// One-shot migration: copy all projects, raw traffic, tasks & audits from `--db` SQLite into this PostgreSQL URL and exit
    #[arg(long)]
    migrate_to_postgres: Option<String>,

    /// Bearer token for authenticating Control API requests
    #[arg(long, env = "SPIDERTRON_TOKEN")]
    token: Option<String>,

    /// Disable bearer auth (only recommended for loopback local dev)
    #[arg(long, default_value_t = false)]
    no_auth: bool,

    /// Optional upstream HTTP proxy host:port to chain traffic through
    #[arg(long, env = "SPIDERTRON_UPSTREAM_PROXY")]
    upstream_proxy: Option<String>,

    /// Default project name to initialize/activate
    #[arg(long, default_value = "default")]
    project: String,

    /// Disable automatic background update checks even if .spidertron-auto-update exists
    #[arg(long, default_value_t = false)]
    no_auto_update: bool,

    /// Do not write the local discovery record that lets `spidertron` find this node
    /// (in $SPIDERTRON_NODES_DIR, else a `nodes` directory beside the default database)
    #[arg(long, default_value_t = false)]
    no_discovery_record: bool,

    /// Internal: wait for a previous spidertrond PID to exit before binding listeners
    #[arg(long, hide = true)]
    wait_pid: Option<u32>,
}

/// Resolves when the process is asked to terminate (SIGTERM on Unix; never elsewhere, where
/// Ctrl+C is the stop signal).
async fn terminate_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    }
    #[cfg(not(unix))]
    {
        std::future::pending::<()>().await
    }
}

fn default_db_path() -> PathBuf {
    spidertron_core::build_info::default_db_path()
}

fn main() -> anyhow::Result<()> {
    // Capture original executable path and arguments before any self-update can replace them on disk.
    let launch_exe = std::env::current_exe().ok();
    let launch_args = spidertron_core::updater::filter_restart_args(
        &std::env::args().skip(1).collect::<Vec<_>>(),
    );

    std::thread::Builder::new()
        .name("spidertrond-main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()?;
            rt.block_on(async_main(launch_exe, launch_args))
        })?
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

async fn async_main(launch_exe: Option<PathBuf>, launch_args: Vec<String>) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    if args.about {
        println!("{}", spidertron_core::build_info::format_about_block("spidertrond"));
        return Ok(());
    }

    if let Some(old_pid) = args.wait_pid {
        spidertron_core::updater::wait_for_pid_exit(old_pid, Duration::from_secs(10));
    }

    let db_path = args.db.unwrap_or_else(default_db_path);

    if let Some(ref pg_url) = args.migrate_to_postgres {
        let src = SqliteStore::open(&db_path)?;
        let dst = PostgresStore::connect(pg_url)?;
        let report = migrate_store(&src, &dst)?;
        println!(
            "Migrated SQLite ({}) -> PostgreSQL: {}",
            db_path.display(),
            serde_json::to_string_pretty(&report)?
        );
        return Ok(());
    }

    let auth_token = if args.no_auth {
        None
    } else {
        args.token.or_else(|| Some(spidertron_core::attribution::new_id()))
    };

    if let Some(ref tok) = auth_token {
        println!("SPIDERTRON_API_TOKEN={tok}");
    }

    let node = RunningNode::start(NodeConfig {
        api_addr: args.api_addr,
        proxy_addr: args.proxy_addr,
        db_path: Some(db_path),
        database_url: args.database_url,
        auth_token: auth_token.clone(),
        upstream_proxy: args.upstream_proxy,
        default_project_name: args.project,
        no_auto_update: args.no_auto_update,
        discovery: (!args.no_discovery_record).then(|| spidertron_core::node_discovery::DiscoveryConfig {
            dir: spidertron_core::node_discovery::default_nodes_dir(),
            kind: spidertron_core::node_discovery::NodeKind::Daemon,
        }),
    })
    .await?;

    let restart_notify = Arc::new(tokio::sync::Notify::new());
    let restart_requested = Arc::new(AtomicBool::new(false));
    {
        let notify = Arc::clone(&restart_notify);
        let flag = Arc::clone(&restart_requested);
        let exe_check = launch_exe.clone();
        node.runtime.set_restart_hook(move || {
            let _ = spidertron_core::updater::resolve_restart_executable(exe_check.as_deref())?;
            if !flag.swap(true, Ordering::SeqCst) {
                notify.notify_one();
            }
            Ok(())
        });
    }

    println!(
        "spidertrond running (node_id={}, backend={}, api=http://{}, proxy=http://{})",
        node.runtime.identity.node_id,
        node.runtime.store.backend_name(),
        node.api_addr,
        node.proxy_addr
    );

    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res?;
            node.shutdown();
        }
        _ = terminate_signal() => {
            // A clean stop on SIGTERM too, so the discovery record is withdrawn.
            node.shutdown();
        }
        _ = restart_notify.notified() => {
            // Give the HTTP 200 OK response a moment to flush before shutting down listeners.
            tokio::time::sleep(Duration::from_millis(150)).await;
            node.shutdown();

            if restart_requested.load(Ordering::SeqCst) {
                let exe = spidertron_core::updater::resolve_restart_executable(launch_exe.as_deref())
                    .map_err(|e| anyhow::anyhow!(e))?;
                let mut cmd = Command::new(&exe);
                cmd.arg("--wait-pid")
                    .arg(std::process::id().to_string())
                    .args(&launch_args)
                    .stdin(Stdio::null());
                if let Some(ref tok) = auth_token {
                    cmd.env("SPIDERTRON_TOKEN", tok);
                }
                cmd.spawn()?;
            }
        }
    }

    Ok(())
}
