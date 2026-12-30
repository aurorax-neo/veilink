use std::io::{Read, Write};

use tokio_util::sync::CancellationToken;

use crate::auth::{install_secret_path, AuthStore, KeyStore, ROLE_ADMIN};
use crate::buildinfo;
use crate::config::{self, ParseFlagsError};
use crate::master;
use crate::node;
use crate::store::Store;
use crate::tunnel;

const KEYS_USAGE: &str = "Usage: veilink keys list|create|revoke [flags]\n\nSubcommands:\n  list              List API keys (prefix only, never plaintext)\n  create [name]     Create a new API key (plaintext shown once)\n  revoke <id>       Revoke an API key by ID\n\nFlags:\n  -database         Database path (default /data/veilink.db)\n  -deployment-key   Deployment key path (default /data/veilink.key)";

const ADMIN_USAGE: &str = "Usage: veilink admin show-install-secret|reset-password [flags]\n\nSubcommands:\n  show-install-secret  Show current one-time .install_secret if setup is still pending\n  reset-password       Reset the sole administrator password (and optionally email)\n\nFlags:\n  -database            Database path (default /data/veilink.db)\n  -deployment-key      Deployment key path (default /data/veilink.key)\n  -email               Optional new administrator email address\n  -password            Optional new password (auto-generated if omitted)";

pub async fn run<W: Write>(
    cancel: CancellationToken,
    args: &[String],
    out: &mut W,
) -> Result<(), String> {
    let mut empty = std::io::empty();
    run_with_input(cancel, args, &mut empty, out).await
}

pub async fn run_with_input<R: Read, W: Write>(
    cancel: CancellationToken,
    raw_args: &[String],
    _input: &mut R,
    out: &mut W,
) -> Result<(), String> {
    if raw_args.is_empty() {
        return Err(
            "usage: veilink master|node|server|client|admin|keys|x25519|mldsa65|vlessenc|version [flags]"
                .to_string(),
        );
    }

    let mut args: Vec<String> = raw_args.to_vec();
    if args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        if args.len() == 1 {
            writeln!(
                out,
                "Usage: veilink master|node|server|client|admin|keys|x25519|mldsa65|vlessenc|version [flags]\nUse veilink help <command> for command help."
            )
            .map_err(|e| e.to_string())?;
            return Ok(());
        }
        if args[0] != "help" || args.len() != 2 {
            return Err("unexpected help arguments".to_string());
        }
        args = vec![args[1].clone(), "--help".to_string()];
    } else if args.len() == 2 && args[1] == "help" {
        args = vec![args[0].clone(), "--help".to_string()];
    }

    let cmd = args[0].as_str();
    if matches!(cmd, "version" | "x25519" | "mldsa65" | "vlessenc")
        && args.len() == 2
        && (args[1] == "--help" || args[1] == "-h")
    {
        writeln!(
            out,
            "Usage: veilink {}\nThis command accepts no flags.",
            cmd
        )
        .map_err(|e| e.to_string())?;
        return Ok(());
    }

    if cmd == "keys" && args.len() == 2 && (args[1] == "--help" || args[1] == "-h") {
        writeln!(out, "{}", KEYS_USAGE).map_err(|e| e.to_string())?;
        return Ok(());
    }

    if cmd == "admin" && args.len() == 2 && (args[1] == "--help" || args[1] == "-h") {
        writeln!(out, "{}", ADMIN_USAGE).map_err(|e| e.to_string())?;
        return Ok(());
    }

    if matches!(cmd, "version" | "x25519" | "mldsa65" | "vlessenc") && args.len() != 1 {
        return Err("unexpected arguments".to_string());
    }

    match cmd {
        "version" => {
            writeln!(
                out,
                "veilink {} ({})",
                buildinfo::version(),
                buildinfo::commit()
            )
            .map_err(|e| e.to_string())?;
            return Ok(());
        }
        "x25519" => {
            let (priv_key, pub_key) = tunnel::generate_x25519()?;
            writeln!(out, "Private key: {}\nPublic key: {}", priv_key, pub_key)
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        "mldsa65" => {
            let (priv_key, pub_key) = tunnel::generate_mldsa65()?;
            writeln!(out, "Private key: {}\nPublic key: {}", priv_key, pub_key)
                .map_err(|e| e.to_string())?;
            return Ok(());
        }
        "vlessenc" => {
            let (x_dec, x_enc, pq_dec, pq_enc) = tunnel::generate_vless_enc()?;
            writeln!(
                out,
                "Authentication: X25519, not Post-Quantum\ndecryption: {}\nencryption: {}\n\nAuthentication: ML-KEM-768, Post-Quantum\ndecryption: {}\nencryption: {}",
                x_dec, x_enc, pq_dec, pq_enc
            )
            .map_err(|e| e.to_string())?;
            return Ok(());
        }
        "keys" => return run_keys(&args[1..], out),
        "admin" => return run_admin(&args[1..], out),
        _ => {}
    }

    if cmd.starts_with('-') {
        return Err(
            "missing role: put master, node, server or client before role flags (example: veilink master -database /data/veilink.db)"
                .to_string(),
        );
    }
    if !matches!(cmd, "master" | "node" | "server" | "client") {
        return Err("unknown command".to_string());
    }

    let cfg = match config::parse_flags_output(cmd, &args[1..], out) {
        Ok(c) => c,
        Err(ParseFlagsError::Help) => return Ok(()),
        Err(ParseFlagsError::Error(m)) => return Err(m),
    };

    match cmd {
        "master" => master::run(cancel, cfg).await,
        "node" => node::run(cancel, cfg, "node")
            .await
            .map_err(|e| e.to_string()),
        "server" => node::run(cancel, cfg, "server")
            .await
            .map_err(|e| e.to_string()),
        "client" => node::run(cancel, cfg, "client")
            .await
            .map_err(|e| e.to_string()),
        _ => Err("unknown command".to_string()),
    }
}

pub fn run_keys<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    for a in args {
        if a == "--help" || a == "-h" {
            writeln!(out, "{}", KEYS_USAGE).map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    if args.is_empty() {
        return Err("usage: veilink keys list|create|revoke [flags]".to_string());
    }

    let mut subcmd = String::new();
    let mut sub_arg = String::new();
    let mut flag_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if subcmd.is_empty() && (a == "list" || a == "create" || a == "revoke") {
            subcmd = a.clone();
            if (subcmd == "create" || subcmd == "revoke")
                && i + 1 < args.len()
                && !args[i + 1].starts_with('-')
            {
                sub_arg = args[i + 1].clone();
                i += 1;
            }
            i += 1;
            continue;
        }
        flag_args.push(a.clone());
        i += 1;
    }

    if subcmd.is_empty() {
        return Err("usage: veilink keys list|create|revoke [flags]".to_string());
    }

    let mut db = "/data/veilink.db".to_string();
    let mut key = "/data/veilink.key".to_string();

    let mut idx = 0;
    while idx < flag_args.len() {
        let raw = &flag_args[idx];
        if !raw.starts_with('-') || raw == "-" {
            return Err(format!(
                "unexpected arguments: {}",
                flag_args[idx..].join(" ")
            ));
        }
        let trimmed = raw
            .strip_prefix("--")
            .or_else(|| raw.strip_prefix('-'))
            .unwrap_or("");
        let (name, inline_val) = match trimmed.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (trimmed, None),
        };
        match name {
            "database" => {
                let v = match inline_val {
                    Some(v) => v,
                    None => {
                        idx += 1;
                        if idx >= flag_args.len() {
                            return Err("flag needs an argument: -database".to_string());
                        }
                        flag_args[idx].clone()
                    }
                };
                db = v;
            }
            "deployment-key" => {
                let v = match inline_val {
                    Some(v) => v,
                    None => {
                        idx += 1;
                        if idx >= flag_args.len() {
                            return Err("flag needs an argument: -deployment-key".to_string());
                        }
                        flag_args[idx].clone()
                    }
                };
                key = v;
            }
            _ => return Err(format!("flag provided but not defined: -{}", name)),
        }
        idx += 1;
    }

    let s = Store::open_existing(&db, &key).map_err(|e| format!("open database: {}", e))?;
    let ks = KeyStore::new(s.db());
    ks.migrate().map_err(|e| e.to_string())?;
    ks.commit_legacy_migration(&mut *out).map_err(|e| e.to_string())?;

    match subcmd.as_str() {
        "list" => {
            let keys = ks.list().map_err(|e| e.to_string())?;
            if keys.is_empty() {
                writeln!(out, "no API keys").map_err(|e| e.to_string())?;
                return Ok(());
            }
            writeln!(
                out,
                "{:<5} {:<20} {:<10} {:<10} CREATED",
                "ID", "NAME", "PREFIX", "ROLE"
            )
            .map_err(|e| e.to_string())?;
            for k in keys {
                writeln!(
                    out,
                    "{:<5} {:<20} {:<10} {:<10} {}",
                    k.id,
                    k.name,
                    k.key_prefix,
                    k.role,
                    k.created_at.format("%Y-%m-%d %H:%M")
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        }
        "create" => {
            let (plaintext, _) = ks
                .create_named(&sub_arg, ROLE_ADMIN)
                .map_err(|e| e.to_string())?;
            writeln!(out, "API Key created (shown only once):\n{}", plaintext)
                .map_err(|e| e.to_string())?;
            Ok(())
        }
        "revoke" => {
            if sub_arg.is_empty() {
                return Err("usage: veilink keys revoke <id>".to_string());
            }
            let id: i64 = sub_arg
                .parse()
                .map_err(|_| "invalid key id".to_string())?;
            ks.revoke(id).map_err(|e| e.to_string())?;
            writeln!(out, "API Key revoked").map_err(|e| e.to_string())?;
            Ok(())
        }
        _ => Err("usage: veilink keys list|create|revoke [flags]".to_string()),
    }
}

pub fn run_admin<W: Write>(args: &[String], out: &mut W) -> Result<(), String> {
    for a in args {
        if a == "--help" || a == "-h" {
            writeln!(out, "{}", ADMIN_USAGE).map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    if args.is_empty() {
        return Err("usage: veilink admin show-install-secret|reset-password [flags]".to_string());
    }
    let subcmd = args[0].as_str();
    if subcmd != "show-install-secret" && subcmd != "reset-password" {
        return Err("usage: veilink admin show-install-secret|reset-password [flags]".to_string());
    }

    let mut db = "/data/veilink.db".to_string();
    let mut key = "/data/veilink.key".to_string();
    let mut email = String::new();
    let mut password = String::new();

    let mut idx = 1usize;
    while idx < args.len() {
        let raw = &args[idx];
        if !raw.starts_with('-') || raw == "-" {
            return Err(format!("unexpected arguments: {}", args[idx..].join(" ")));
        }
        let trimmed = raw
            .strip_prefix("--")
            .or_else(|| raw.strip_prefix('-'))
            .unwrap_or("");
        let (name, inline_val) = match trimmed.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (trimmed, None),
        };
        let next_val = |inline: Option<String>, pos: &mut usize| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v);
            }
            *pos += 1;
            if *pos >= args.len() {
                return Err(format!("flag needs an argument: -{name}"));
            }
            Ok(args[*pos].clone())
        };
        match name {
            "database" => db = next_val(inline_val, &mut idx)?,
            "deployment-key" => key = next_val(inline_val, &mut idx)?,
            "email" => email = next_val(inline_val, &mut idx)?,
            "password" => password = next_val(inline_val, &mut idx)?,
            _ => return Err(format!("flag provided but not defined: -{name}")),
        }
        idx += 1;
    }

    if subcmd == "show-install-secret" {
        if let Some(path) = install_secret_path(&db) {
            if let Ok(text) = std::fs::read_to_string(&path) {
                let secret = text.trim();
                if !secret.is_empty() {
                    writeln!(out, "Install Secret ({}):\n{}", path.display(), secret)
                        .map_err(|e| e.to_string())?;
                    return Ok(());
                }
            }
        }
        return Err("no pending .install_secret found (instance may already be initialized)".to_string());
    }

    let s = Store::open_existing(&db, &key).map_err(|e| format!("open database: {e}"))?;
    let auth = AuthStore::new(s.db());
    auth.migrate().map_err(|e| e.to_string())?;
    let (final_email, final_pw) = auth
        .cli_reset_password(
            if email.is_empty() { None } else { Some(email.as_str()) },
            if password.is_empty() { None } else { Some(password.as_str()) },
        )
        .map_err(|e| e.to_string())?;
    writeln!(
        out,
        "Administrator password reset (all previous sessions revoked):\nEmail:    {}\nPassword: {}",
        final_email, final_pw
    )
    .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[tokio::test]
    async fn veilink_node_subcommand_parses_and_help_works() {
        for help_args in [
            vec!["help".to_string(), "node".to_string()],
            vec!["node".to_string(), "--help".to_string()],
            vec!["node".to_string(), "-h".to_string()],
            vec!["node".to_string(), "help".to_string()],
        ] {
            let mut out = Vec::new();
            run(CancellationToken::new(), &help_args, &mut out)
                .await
                .unwrap_or_else(|e| panic!("help args {help_args:?} failed: {e}"));
            let text = String::from_utf8_lossy(&out);
            assert!(
                text.contains("Usage: veilink node [flags]"),
                "expected Usage: veilink node [flags], got: {text}"
            );
        }

        let mut root_help = Vec::new();
        run(
            CancellationToken::new(),
            &["--help".to_string()],
            &mut root_help,
        )
        .await
        .unwrap();
        assert!(
            String::from_utf8_lossy(&root_help).contains("node"),
            "top-level usage must advertise `node` subcommand"
        );

        let parsed = config::parse_flags(
            "node",
            &[
                "-master-addr".to_string(),
                "https://hub.example.com:8443".to_string(),
                "-node-id".to_string(),
                "peer-cli-1".to_string(),
                "-enroll-token".to_string(),
                "tok-xyz".to_string(),
            ],
        )
        .expect("parse veilink node flags");
        assert_eq!(parsed.master_addr, "https://hub.example.com:8443");
        assert_eq!(parsed.node_id, "peer-cli-1");
        assert_eq!(parsed.enroll_token, "tok-xyz");

        // Also run `veilink node -master-addr offline -bootstrap-state ...` with a peer Snapshot
        // and pre-cancelled token to verify end-to-end CLI -> node::run("node") dispatch.
        let tmp = tempfile::tempdir().unwrap();
        let snap = crate::model::Snapshot {
            revision: 1,
            node: crate::model::Node {
                id: "peer-cli-1".to_string(),
                name: "peer-cli-1".to_string(),
                role: crate::model::ROLE_PEER.to_string(),
                ..Default::default()
            },
            ..Default::default()
        };
        let boot = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&node::DiskState {
                node_id: "peer-cli-1".to_string(),
                master: "offline".to_string(),
                credential: String::new(),
                snapshot: Some(snap),
            })
            .unwrap(),
        );
        let cancel = CancellationToken::new();
        cancel.cancel();
        let mut out = Vec::new();
        run(
            cancel,
            &[
                "node".to_string(),
                "-master-addr".to_string(),
                "offline".to_string(),
                "-node-id".to_string(),
                "peer-cli-1".to_string(),
                "-state-dir".to_string(),
                tmp.path().join("state").to_string_lossy().into_owned(),
                "-bootstrap-state".to_string(),
                boot,
            ],
            &mut out,
        )
        .await
        .expect("veilink node offline bootstrap run must succeed");
    }
}
