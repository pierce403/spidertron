use crate::Cli;
use anyhow::Result;
use clap::{Args, Subcommand};
use spidertron_proxy::chain::{execute_chain, ChainCommand, ChainRequest};

#[derive(Args, Debug, Clone)]
pub(crate) struct ChainArgs {
    #[arg(long, env = "SPIDERTRON_CHAIN_RPC_URL")] rpc_url: String,
    #[arg(long)] chain_id: u64,
    #[arg(long, default_value_t = false)] allow_testnet: bool,
    #[command(subcommand)] command: CliChainCommand,
}

#[derive(Subcommand, Debug, Clone)]
enum CliChainCommand {
    State { address: String, #[arg(long, default_value = "latest")] block: String },
    Contract { address: String, #[arg(long)] storage_slot: Option<String>, #[arg(long, default_value = "latest")] block: String },
    Call { to: String, #[arg(long)] data: String, #[arg(long)] from: Option<String>, #[arg(long, default_value = "latest")] block: String },
    SendRaw { #[arg(long)] signed_tx: String, #[arg(long, default_value_t = false)] disposable_wallet: bool },
    SignLegacy {
        #[arg(long)] nonce: u64, #[arg(long)] gas_price: u64, #[arg(long)] gas_limit: u64,
        #[arg(long)] to: Option<String>, #[arg(long, default_value_t = 0)] value: u64,
        #[arg(long, default_value = "0x")] data: String,
        #[arg(long, conflicts_with = "key_env")] key_file: Option<std::path::PathBuf>,
        #[arg(long, conflicts_with = "key_file")] key_env: Option<String>,
        #[arg(long, default_value_t = false)] broadcast: bool,
        #[arg(long, default_value_t = false)] disposable_wallet: bool,
    },
}

impl From<CliChainCommand> for ChainCommand {
    fn from(value: CliChainCommand) -> Self { match value {
        CliChainCommand::State { address, block } => Self::State { address, block },
        CliChainCommand::Contract { address, storage_slot, block } => Self::Contract { address, storage_slot, block },
        CliChainCommand::Call { to, data, from, block } => Self::Call { to, data, from, block },
        CliChainCommand::SendRaw { signed_tx, disposable_wallet } => Self::SendRaw { signed_tx, disposable_wallet },
        CliChainCommand::SignLegacy { nonce, gas_price, gas_limit, to, value, data, key_file, key_env, broadcast, disposable_wallet } => Self::SignLegacy { nonce, gas_price, gas_limit, to, value, data, key_file, key_env, broadcast, disposable_wallet },
    }}
}

pub(crate) async fn run_chain(_cli: &Cli, args: ChainArgs) -> Result<()> {
    let output = execute_chain(ChainRequest { rpc_url: args.rpc_url, chain_id: args.chain_id, allow_testnet: args.allow_testnet, command: args.command.into() }).await?;
    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}
