mod fs_gate;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fs_gate::{open_confined_read, open_confined_write, FsGateError, RootDir};
use sha2::{Digest, Sha256};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_READ_BYTES: u64 = 16 * 1024 * 1024;

struct FsContext {
    root: RootDir,
    scope_prefix: String,
    issuer_key: VerifyingKey,
}

fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

fn hex_decode(s: &str) -> Result<Vec<u8>, &'static str> {
    if !s.len().is_multiple_of(2) {
        return Err("odd_hex_len");
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.chunks_exact(2) {
        let hi = from_hex(chunk[0])?;
        let lo = from_hex(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn from_hex(b: u8) -> Result<u8, &'static str> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("bad_hex"),
    }
}

fn compute_entry_hash(
    seq: u64,
    prev_hash: &[u8; 32],
    lease_id: &[u8],
    action: &str,
    resource: &[u8],
    at_ns: u64,
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_be_bytes());
    hasher.update(prev_hash);
    hasher.update(lease_id);
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    hasher.update(resource);
    hasher.update(b"|");
    hasher.update(at_ns.to_be_bytes());
    hasher.finalize().into()
}

struct ChainState {
    seq: u64,
    tip: [u8; 32],
}

fn load_and_verify_log(log_path: &Path) -> Result<ChainState, String> {
    if !log_path.exists() {
        return Ok(ChainState {
            seq: 0,
            tip: [0u8; 32],
        });
    }
    let f = File::open(log_path).map_err(|e| format!("open_log: {e}"))?;
    let reader = BufReader::new(f);
    let mut expected_seq: u64 = 0;
    let mut prev_hash: [u8; 32] = [0u8; 32];

    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res.map_err(|e| format!("read_line {}: {e}", idx + 1))?;
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split(' ').collect();
        if parts.len() != 6 {
            return Err(format!("line {}: malformed_field_count", idx + 1));
        }
        let seq: u64 = parts[0]
            .parse()
            .map_err(|_| format!("line {}: bad_seq", idx + 1))?;
        let rec_prev = hex_decode(parts[1]).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let rec_hash = hex_decode(parts[2]).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let lease_id = hex_decode(parts[3]).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let action = parts[4];
        let rest: Vec<&str> = parts[5].split('@').collect();
        if rest.len() != 2 {
            return Err(format!("line {}: bad_resource_at", idx + 1));
        }
        let resource = hex_decode(rest[0]).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let at_ns: u64 = rest[1]
            .parse()
            .map_err(|_| format!("line {}: bad_at_ns", idx + 1))?;

        expected_seq += 1;
        if seq != expected_seq {
            return Err(format!(
                "line {}: seq_mismatch got {} expected {}",
                idx + 1,
                seq,
                expected_seq
            ));
        }
        if rec_prev.as_slice() != prev_hash {
            return Err(format!("line {}: prev_hash_mismatch", idx + 1));
        }
        let computed = compute_entry_hash(seq, &prev_hash, &lease_id, action, &resource, at_ns);
        if rec_hash.as_slice() != computed {
            return Err(format!("line {}: entry_hash_mismatch", idx + 1));
        }
        prev_hash = computed;
    }

    Ok(ChainState {
        seq: expected_seq,
        tip: prev_hash,
    })
}

fn now_unix_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn append_audit(
    log_path: &Path,
    state: &mut ChainState,
    lease_hex: &str,
    lease_id: &[u8],
    action: &str,
    resource_hex: &str,
    resource: &[u8],
    at_ns: u64,
) -> Result<(u64, [u8; 32], [u8; 32]), &'static str> {
    let next_seq = state.seq + 1;
    let prev = state.tip;
    let entry = compute_entry_hash(next_seq, &prev, lease_id, action, resource, at_ns);
    let record_line = format!(
        "{} {} {} {} {} {}@{}\n",
        next_seq,
        hex_encode(&prev),
        hex_encode(&entry),
        lease_hex,
        action,
        resource_hex,
        at_ns
    );
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .and_then(|mut f| {
            f.write_all(record_line.as_bytes())?;
            f.sync_all()
        })
        .map_err(|_| "sink_unavailable")?;
    state.seq = next_seq;
    state.tip = entry;
    Ok((next_seq, prev, entry))
}

fn authorize_fs_request<'a>(
    ctx: &FsContext,
    action: &str,
    lease_id: &str,
    issuer: &str,
    subject: &str,
    scope_prefix: &str,
    expires_at_ns: u64,
    sig_bytes: &[u8],
    path: &'a str,
) -> Result<(&'a str, u64), &'static str> {
    if sig_bytes.len() != 64 {
        return Err("invalid_signature");
    }
    let canonical = format!(
        "jfp.lease.v1|{lease_id}|{issuer}|{subject}|{action}|{scope_prefix}|{expires_at_ns}"
    );
    let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
    let sig = Signature::from_bytes(&sig_arr);
    if ctx.issuer_key.verify_strict(canonical.as_bytes(), &sig).is_err() {
        return Err("invalid_signature");
    }
    let now_ns = now_unix_ns();
    if now_ns >= expires_at_ns {
        return Err("expired");
    }
    if scope_prefix != ctx.scope_prefix {
        return Err("out_of_scope");
    }
    let rel = path
        .strip_prefix(&ctx.scope_prefix)
        .and_then(|rest| rest.strip_prefix('/'))
        .ok_or("out_of_scope")?;
    fs_gate::validate_relative_path(rel).map_err(|_| "path_traversal")?;
    Ok((rel, now_ns))
}

fn fs_err_code(e: FsGateError) -> &'static str {
    match e {
        FsGateError::PathTraversal => "path_traversal",
        FsGateError::SymlinkRejected | FsGateError::NotRegularFile => "symlink_rejected",
        FsGateError::NotFound => "not_found",
        FsGateError::Io(_) => "io_error",
    }
}

fn handle_client(
    stream: UnixStream,
    log_path: &Path,
    state: &mut ChainState,
    fs_ctx: Option<&FsContext>,
) -> std::io::Result<()> {
    let mut writer = stream.try_clone()?;
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    let n = reader.read_line(&mut line)?;
    if n == 0 {
        return Ok(());
    }
    let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
    let parts: Vec<&str> = trimmed.split(' ').collect();

    let reply = match parts.as_slice() {
        ["SHA256", msg_hex] => match hex_decode(msg_hex) {
            Ok(msg) => {
                let digest: [u8; 32] = Sha256::digest(&msg).into();
                format!("OK {}\n", hex_encode(&digest))
            }
            Err(e) => format!("ERR {e}\n"),
        },
        ["VERIFY", pk_hex, sig_hex, msg_hex] => {
            match (hex_decode(pk_hex), hex_decode(sig_hex), hex_decode(msg_hex)) {
                (Ok(pk_bytes), Ok(sig_bytes), Ok(msg)) => {
                    let ok = if pk_bytes.len() == 32 && sig_bytes.len() == 64 {
                        let pk_arr: [u8; 32] = pk_bytes.try_into().unwrap();
                        let sig_arr: [u8; 64] = sig_bytes.try_into().unwrap();
                        match VerifyingKey::from_bytes(&pk_arr) {
                            Ok(vk) => {
                                let sig = Signature::from_bytes(&sig_arr);
                                vk.verify_strict(&msg, &sig).is_ok()
                            }
                            Err(_) => false,
                        }
                    } else {
                        false
                    };
                    if ok {
                        "OK 1\n".to_string()
                    } else {
                        "OK 0\n".to_string()
                    }
                }
                _ => "ERR bad_hex\n".to_string(),
            }
        }
        ["APPEND", lease_hex, action, at_ns_str, resource_hex] => {
            match (
                hex_decode(lease_hex),
                at_ns_str.parse::<u64>(),
                hex_decode(resource_hex),
            ) {
                (Ok(lease_id), Ok(at_ns), Ok(resource)) => {
                    let next_seq = state.seq + 1;
                    let prev = state.tip;
                    let entry = compute_entry_hash(
                        next_seq,
                        &prev,
                        &lease_id,
                        action,
                        &resource,
                        at_ns,
                    );
                    let record_line = format!(
                        "{} {} {} {} {} {}@{}\n",
                        next_seq,
                        hex_encode(&prev),
                        hex_encode(&entry),
                        lease_hex,
                        action,
                        resource_hex,
                        at_ns
                    );
                    let write_res = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(log_path)
                        .and_then(|mut f| {
                            f.write_all(record_line.as_bytes())?;
                            f.sync_all()
                        });
                    match write_res {
                        Ok(()) => {
                            state.seq = next_seq;
                            state.tip = entry;
                            format!(
                                "OK {} {} {}\n",
                                next_seq,
                                hex_encode(&prev),
                                hex_encode(&entry)
                            )
                        }
                        Err(_) => "ERR io_write\n".to_string(),
                    }
                }
                _ => "ERR bad_args\n".to_string(),
            }
        }
        ["FS_READ", lease_hex, issuer_hex, subj_hex, scope_hex, exp_str, sig_hex, path_hex] => {
            match fs_ctx {
                None => "ERR fs_not_configured\n".to_string(),
                Some(ctx) => {
                    let parsed = (|| -> Result<String, &'static str> {
                        let lease_bytes = hex_decode(lease_hex)?;
                        let issuer_bytes = hex_decode(issuer_hex)?;
                        let subj_bytes = hex_decode(subj_hex)?;
                        let scope_bytes = hex_decode(scope_hex)?;
                        let sig_bytes = hex_decode(sig_hex)?;
                        let path_bytes = hex_decode(path_hex)?;
                        let exp: u64 = exp_str.parse().map_err(|_| "bad_args")?;
                        let lease_id = std::str::from_utf8(&lease_bytes).map_err(|_| "bad_utf8")?;
                        let issuer = std::str::from_utf8(&issuer_bytes).map_err(|_| "bad_utf8")?;
                        let subj = std::str::from_utf8(&subj_bytes).map_err(|_| "bad_utf8")?;
                        let scope = std::str::from_utf8(&scope_bytes).map_err(|_| "bad_utf8")?;
                        let path = std::str::from_utf8(&path_bytes).map_err(|_| "bad_utf8")?;

                        let (rel, now_ns) = authorize_fs_request(
                            ctx, "fs.read", lease_id, issuer, subj, scope, exp, &sig_bytes, path,
                        )?;
                        let file = open_confined_read(&ctx.root, rel).map_err(fs_err_code)?;
                        let mut data = Vec::new();
                        file.take(MAX_READ_BYTES + 1)
                            .read_to_end(&mut data)
                            .map_err(|_| "io_error")?;
                        if data.len() as u64 > MAX_READ_BYTES {
                            return Err("too_large");
                        }
                        let (seq, _prev, entry) = append_audit(
                            log_path,
                            state,
                            lease_hex,
                            &lease_bytes,
                            "fs.read",
                            path_hex,
                            &path_bytes,
                            now_ns,
                        )?;
                        Ok(format!(
                            "OK {} {} {}\n",
                            seq,
                            hex_encode(&entry),
                            hex_encode(&data)
                        ))
                    })();
                    match parsed {
                        Ok(ok) => ok,
                        Err(code) => format!("ERR {code}\n"),
                    }
                }
            }
        }
        ["FS_WRITE", lease_hex, issuer_hex, subj_hex, scope_hex, exp_str, sig_hex, path_hex, content_hex] => {
            match fs_ctx {
                None => "ERR fs_not_configured\n".to_string(),
                Some(ctx) => {
                    let parsed = (|| -> Result<String, &'static str> {
                        let lease_bytes = hex_decode(lease_hex)?;
                        let issuer_bytes = hex_decode(issuer_hex)?;
                        let subj_bytes = hex_decode(subj_hex)?;
                        let scope_bytes = hex_decode(scope_hex)?;
                        let sig_bytes = hex_decode(sig_hex)?;
                        let path_bytes = hex_decode(path_hex)?;
                        let content = hex_decode(content_hex)?;
                        let exp: u64 = exp_str.parse().map_err(|_| "bad_args")?;
                        let lease_id = std::str::from_utf8(&lease_bytes).map_err(|_| "bad_utf8")?;
                        let issuer = std::str::from_utf8(&issuer_bytes).map_err(|_| "bad_utf8")?;
                        let subj = std::str::from_utf8(&subj_bytes).map_err(|_| "bad_utf8")?;
                        let scope = std::str::from_utf8(&scope_bytes).map_err(|_| "bad_utf8")?;
                        let path = std::str::from_utf8(&path_bytes).map_err(|_| "bad_utf8")?;

                        let (rel, now_ns) = authorize_fs_request(
                            ctx, "fs.write", lease_id, issuer, subj, scope, exp, &sig_bytes, path,
                        )?;
                        let mut file = open_confined_write(&ctx.root, rel).map_err(fs_err_code)?;
                        let (seq, _prev, entry) = append_audit(
                            log_path,
                            state,
                            lease_hex,
                            &lease_bytes,
                            "fs.write",
                            path_hex,
                            &path_bytes,
                            now_ns,
                        )?;
                        file.write_all(&content).map_err(|_| "io_error")?;
                        file.sync_all().map_err(|_| "io_error")?;
                        Ok(format!("OK {} {}\n", seq, hex_encode(&entry)))
                    })();
                    match parsed {
                        Ok(ok) => ok,
                        Err(code) => format!("ERR {code}\n"),
                    }
                }
            }
        }
        _ => "ERR unknown_cmd\n".to_string(),
    };

    writer.write_all(reply.as_bytes())?;
    writer.flush()
}

fn cmd_serve(socket_path: &str, log_path: &str, fs_ctx: Option<FsContext>) {
    let sock = Path::new(socket_path);
    if sock.exists() {
        let _ = std::fs::remove_file(sock);
    }
    let log = Path::new(log_path);
    let mut state = match load_and_verify_log(log) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("fatal: existing log failed verification: {e}");
            process::exit(2);
        }
    };

    let listener = UnixListener::bind(sock).unwrap_or_else(|e| {
        eprintln!("fatal: bind {socket_path}: {e}");
        process::exit(1);
    });
    let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600));

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let _ = handle_client(stream, log, &mut state, fs_ctx.as_ref());
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
}

fn cmd_serve_fs(
    socket_path: &str,
    log_path: &str,
    root_dir: &str,
    scope_prefix: &str,
    pk_hex: &str,
) {
    let pk_bytes = hex_decode(pk_hex).unwrap_or_else(|e| {
        eprintln!("bad pubkey hex: {e}");
        process::exit(2);
    });
    if pk_bytes.len() != 32 {
        eprintln!("pubkey must be 32 bytes");
        process::exit(2);
    }
    let pk_arr: [u8; 32] = pk_bytes.try_into().unwrap();
    let issuer_key = VerifyingKey::from_bytes(&pk_arr).unwrap_or_else(|e| {
        eprintln!("invalid Ed25519 pubkey: {e}");
        process::exit(2);
    });
    let root = RootDir::open(Path::new(root_dir)).unwrap_or_else(|e| {
        eprintln!("fatal: open root dir {root_dir}: {e}");
        process::exit(1);
    });
    cmd_serve(
        socket_path,
        log_path,
        Some(FsContext {
            root,
            scope_prefix: scope_prefix.to_string(),
            issuer_key,
        }),
    );
}

fn cmd_sign(seed_hex: &str, msg_hex: &str) {
    let seed = hex_decode(seed_hex).unwrap_or_else(|e| {
        eprintln!("bad seed hex: {e}");
        process::exit(2);
    });
    if seed.len() != 32 {
        eprintln!("seed must be 32 bytes");
        process::exit(2);
    }
    let msg = hex_decode(msg_hex).unwrap_or_else(|e| {
        eprintln!("bad msg hex: {e}");
        process::exit(2);
    });
    let seed_arr: [u8; 32] = seed.try_into().unwrap();
    let sk = SigningKey::from_bytes(&seed_arr);
    let vk = sk.verifying_key();
    let sig = sk.sign(&msg);
    println!("{} {}", hex_encode(vk.as_bytes()), hex_encode(&sig.to_bytes()));
}

fn cmd_serve_sensor_fixture(socket_path: &str, seed_hex: &str) {
    let seed = hex_decode(seed_hex).unwrap_or_else(|e| {
        eprintln!("bad seed hex: {e}");
        process::exit(2);
    });
    if seed.len() != 32 {
        eprintln!("seed must be 32 bytes");
        process::exit(2);
    }
    let seed_arr: [u8; 32] = seed.try_into().unwrap();
    let sk = SigningKey::from_bytes(&seed_arr);
    let pk_hex = hex_encode(sk.verifying_key().as_bytes());

    let ts = "\"2026-12-29T15:30:00Z\"";
    let payload = "{\"kind\":\"Vision\",\"data\":{\"camera_id\":\"cam-01\",\"frame_id\":\"f-42\",\"frame_sha256\":\"4242424242424242424242424242424242424242424242424242424242424242\",\"track_id\":7,\"event\":\"wave\",\"label\":\"wave\",\"bbox\":[0.1,0.2,0.3,0.4],\"raw_score\":0.92,\"detector_model\":\"motion-gesture@v1\"}}";
    let meta = "{\"confidence\":0.92,\"source_id\":\"cam-01\",\"noise\":0.0}";
    let canonical = format!("[{ts},{payload},{meta}]");
    let atom_id: [u8; 32] = Sha256::digest(canonical.as_bytes()).into();
    let sig = sk.sign(canonical.as_bytes());
    let reply = format!(
        "{{\"ok\":true,\"atoms\":[{{\"atom_id\":\"{}\",\"timestamp\":{ts},\"payload\":{payload},\"metadata\":{meta},\"auth\":{{\"signature\":\"{}\",\"key_id\":\"{pk_hex}\"}}}}]}}\n",
        hex_encode(&atom_id),
        hex_encode(&sig.to_bytes()),
    );

    let sock = Path::new(socket_path);
    if sock.exists() {
        let _ = std::fs::remove_file(sock);
    }
    let listener = UnixListener::bind(sock).unwrap_or_else(|e| {
        eprintln!("fatal: bind {socket_path}: {e}");
        process::exit(1);
    });
    let _ = std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600));
    if let Some(Ok(mut stream)) = listener.incoming().next() {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        let _ = reader.read_line(&mut req_line);
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.flush();
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("serve") if args.len() == 4 => cmd_serve(&args[2], &args[3], None),
        Some("serve-fs") if args.len() == 7 => {
            cmd_serve_fs(&args[2], &args[3], &args[4], &args[5], &args[6])
        }
        Some("serve-sensor-fixture") if args.len() == 4 => {
            cmd_serve_sensor_fixture(&args[2], &args[3])
        }
        Some("sign") if args.len() == 4 => cmd_sign(&args[2], &args[3]),
        Some("now-ns") if args.len() == 2 => println!("{}", now_unix_ns()),
        Some("verify-log") if args.len() == 3 => match load_and_verify_log(Path::new(&args[2])) {
            Ok(st) => {
                println!("VALID seq={} tip={}", st.seq, hex_encode(&st.tip));
            }
            Err(e) => {
                eprintln!("INVALID: {e}");
                process::exit(1);
            }
        },
        _ => {
            eprintln!("usage:\n  jfp-audit-daemon serve <socket> <log>\n  jfp-audit-daemon serve-fs <socket> <log> <root_dir> <scope_prefix> <pubkey_hex>\n  jfp-audit-daemon serve-sensor-fixture <socket> <seed_hex>\n  jfp-audit-daemon sign <seed_hex> <msg_hex>\n  jfp-audit-daemon now-ns\n  jfp-audit-daemon verify-log <log>");
            process::exit(2);
        }
    }
}
