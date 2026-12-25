//! ciss — reverse engineering & binary vulnerability inspection tool.

mod commands;

use anyhow::Result;
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "ciss", version, about = "Binary vulnerability inspection & reverse engineering tool", long_about = None)]
struct Cli {
    /// Agent mode: compact JSON, no banners, deduped, info filtered.
    #[arg(long, global = true)]
    ai: bool,
    /// Bounty mode: high+ severity only (implies --ai).
    #[arg(short, long, global = true)]
    bounty: bool,
    /// Minimum severity to report.
    #[arg(long, global = true, value_enum)]
    min_severity: Option<MinSeverity>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Show binary metadata and hardening posture.
    Info {
        /// Path to the binary.
        file: String,
    },
    /// Extract printable and wide strings.
    Strings {
        /// Path to the binary.
        file: String,
        /// Minimum string length.
        #[arg(short, long, default_value_t = 6)]
        min_len: usize,
        /// Only wide (UTF-16) strings.
        #[arg(long)]
        wide: bool,
    },
    /// Disassemble the binary (linear sweep or function recovery).
    Disasm {
        /// Path to the binary.
        file: String,
        /// Disassemble a specific address (hex).
        #[arg(short, long)]
        addr: Option<String>,
        /// Number of instructions to show.
        #[arg(short, long, default_value_t = 32)]
        count: usize,
        /// Recover and disassemble all functions (slower).
        #[arg(short, long)]
        functions: bool,
    },
    /// Run vulnerability analysis passes.
    Scan {
        /// Path to the binary.
        file: String,
        /// Comma-separated pass names to run (empty = all).
        #[arg(short, long)]
        only: Option<String>,
        /// Output format (ignored in --ai mode).
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Write output to this file.
        #[arg(long)]
        output: Option<String>,
    },
    /// List available analysis passes.
    Passes,
    /// Scan a directory of binaries in batch.
    Batch {
        /// Path to the directory.
        dir: String,
        /// Comma-separated pass names to run (empty = all).
        #[arg(short, long)]
        only: Option<String>,
        /// Output format (ignored in --ai mode).
        #[arg(short, long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Write report to this file.
        #[arg(long)]
        output: Option<String>,
        /// Deduplicate identical findings across binaries.
        #[arg(long)]
        dedup: bool,
    },
    /// Snapshot a directory of binaries for later diffing.
    Snapshot {
        /// Path to the directory.
        dir: String,
        /// Tag name for this snapshot.
        #[arg(short, long)]
        tag: String,
        /// Write snapshot to this file (default: stdout).
        #[arg(long)]
        output: Option<String>,
    },
    /// Diff two binary snapshots.
    Diff {
        /// Path to the old snapshot JSON.
        old: String,
        /// Path to the new snapshot JSON.
        new: String,
        /// Only show changed binaries.
        #[arg(long)]
        modified_only: bool,
        /// Also scan modified/added binaries for findings.
        #[arg(long)]
        scan: bool,
    },
    /// Generate a vulnerability report (MSRC or HTML).
    Report {
        /// Path to the binary.
        file: String,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Msrc)]
        format: ReportFormat,
        /// Write report to this file (default: stdout).
        #[arg(long)]
        output: Option<String>,
    },
    /// List IAT entries with virtual addresses (PE only).
    Iat {
        /// Path to the binary.
        file: String,
    },
    /// Find cross-references to an import or string.
    Xrefs {
        /// Path to the binary.
        file: String,
        /// Import name or string to search for.
        query: String,
        /// Show N instructions of context around each call site.
        #[arg(short = 'n', long, default_value_t = 0)]
        context: usize,
    },
    /// Check CreateFileW/NtCreateFile calls for reparse-point safety.
    Reparse {
        /// Path to the binary.
        file: String,
    },
    /// Find candidate vtables (aligned code-pointer arrays in data sections).
    Vtables {
        /// Path to the binary.
        file: String,
        /// Minimum number of consecutive code pointers.
        #[arg(short = 'n', long, default_value_t = 2)]
        min_entries: usize,
    },
    /// Audit Windows system state from exported data.
    Audit {
        #[command(subcommand)]
        audit_cmd: AuditCommands,
    },
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Service path audit — unquoted paths, writable dirs, DLL search order.
    Services {
        /// JSON file from Get-CimInstance Win32_Service (or "-" for stdin).
        file: String,
    },
    /// Registry ACL scan — permissions on HKLM service/driver keys.
    Registry {
        /// JSON file from Get-Acl on service registry keys (or "-" for stdin).
        file: String,
    },
    /// Scheduled task audit — task permissions, command paths, DLL locations.
    Tasks {
        /// JSON file from Get-ScheduledTask export (or "-" for stdin).
        file: String,
    },
    /// COM object enumeration — auto-elevate CLSIDs, activation permissions.
    Com {
        /// JSON file from CLSID registry enumeration (or "-" for stdin).
        file: String,
    },
    /// Token/privilege enumeration — what privileges the current user has.
    Tokens {
        /// JSON file from whoami /priv output (or "-" for stdin).
        file: String,
    },
    /// Named pipe enumeration — open pipes, owners, impersonation settings.
    Pipes {
        /// JSON file from pipe enumeration (or "-" for stdin).
        file: String,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum MinSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum ReportFormat {
    Msrc,
    Html,
}

/// Global options resolved from --ai, --bounty, --min-severity.
pub struct AiOpts {
    pub ai: bool,
    pub min_severity: MinSeverity,
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    let ai_mode = cli.ai || cli.bounty;

    // In ai mode, suppress tracing output
    if !ai_mode {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    let min_severity = if cli.bounty {
        MinSeverity::High
    } else {
        cli.min_severity.unwrap_or(MinSeverity::Info)
    };

    let opts = AiOpts { ai: ai_mode, min_severity };

    match cli.command {
        Commands::Info { file } => commands::info::run(&file, &opts),
        Commands::Strings { file, min_len, wide } => commands::strings::run(&file, min_len, wide),
        Commands::Disasm {
            file,
            addr,
            count,
            functions,
        } => commands::disasm::run(&file, addr, count, functions, &opts),
        Commands::Scan {
            file,
            only,
            format,
            output,
        } => commands::scan::run(&file, only, format, output, &opts),
        Commands::Passes => commands::passes::run(),
        Commands::Batch {
            dir,
            only,
            format,
            output,
            dedup,
        } => commands::batch::run(&dir, only, format, output, dedup, &opts),
        Commands::Snapshot { dir, tag, output } => commands::snapshot::run(&dir, &tag, output),
        Commands::Diff {
            old,
            new,
            modified_only,
            scan,
        } => commands::diff::run(&old, &new, modified_only, scan, &opts),
        Commands::Report {
            file,
            format,
            output,
        } => commands::report::run(&file, format, output),
        Commands::Iat { file } => commands::xrefs::run_iat(&file, &opts),
        Commands::Xrefs { file, query, context } => commands::xrefs::run_xrefs(&file, &query, context, &opts),
        Commands::Reparse { file } => commands::xrefs::run_reparse(&file, &opts),
        Commands::Vtables { file, min_entries } => commands::xrefs::run_vtables(&file, min_entries, &opts),
        Commands::Audit { audit_cmd } => match audit_cmd {
            AuditCommands::Services { file } => commands::audit::services::run(&file, &opts),
            AuditCommands::Registry { file } => commands::audit::registry::run(&file, &opts),
            AuditCommands::Tasks { file } => commands::audit::tasks::run(&file, &opts),
            AuditCommands::Com { file } => commands::audit::com::run(&file, &opts),
            AuditCommands::Tokens { file } => commands::audit::tokens::run(&file, &opts),
            AuditCommands::Pipes { file } => commands::audit::pipes::run(&file, &opts),
        },
    }
}
