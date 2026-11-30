use clap::Parser;
use spidertron_node::{NodeConfig, RunningNode};
use spidertron_store::{migrate_store, PostgresStore, SqliteStore};
use std::path::PathBuf;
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
}

fn default_db_path() -> PathBuf {
    spidertron_core::build_info::default_db_path()
}

fn main() -> anyhow::Result<()> {
    std::thread::Builder::new()
        .name("spidertrond-main".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .thread_stack_size(8 * 1024 * 1024)
                .build()?;
            rt.block_on(async_main())
        })?
        .join()
        .unwrap_or_else(|payload| std::panic::resume_unwind(payload))
}

async fn async_main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")))
        .init();

    let args = Args::parse();
    if args.about {
        println!("{}", spidertron_core::build_info::format_about_block("spidertrond"));
        return Ok(());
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
        auth_token,
        upstream_proxy: args.upstream_proxy,
        default_project_name: args.project,
        no_auto_update: args.no_auto_update,
    })
    .await?;

    println!(
        "spidertrond running (node_id={}, backend={}, api=http://{}, proxy=http://{})",
        node.runtime.identity.node_id,
        node.runtime.store.backend_name(),
        node.api_addr,
        node.proxy_addr
    );

    tokio::signal::ctrl_c().await?;
    node.shutdown();
    Ok(())
}
