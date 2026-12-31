use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use chrono::Utc;
use tauri::{AppHandle, Emitter};

use crate::{
    state::{AppState, StateRefs},
    types::{
        ClassifiedError, DownloadEvent, DownloadEventKind, DownloadFileProgress, DownloadRecord,
        DownloadRequest, DownloadStatus, SourceMode,
    },
    util::{
        apply_hidden_process_flags, attach_child_to_kill_on_close_job, parse_progress, strip_ansi,
        write_json, TdlDatabaseGuard,
    },
};

const OUTPUT_THROTTLE_INTERVAL: Duration = Duration::from_millis(180);
const OUTPUT_TAIL_MAX_LINES: usize = 24;
const MAX_TRANSIENT_RETRIES: usize = 3;

#[derive(Debug, Default)]
pub struct OutputTail {
    lines: VecDeque<String>,
}

impl OutputTail {
    fn push(&mut self, line: &str) {
        if self.lines.len() >= OUTPUT_TAIL_MAX_LINES {
            self.lines.pop_front();
        }
        self.lines
            .push_back(crate::redaction::redact_support_text(line));
    }

    fn joined(&self) -> Option<String> {
        (!self.lines.is_empty()).then(|| self.lines.iter().cloned().collect::<Vec<_>>().join("\n"))
    }
}

pub type SharedOutputTail = Arc<Mutex<OutputTail>>;

pub fn shared_output_tail() -> SharedOutputTail {
    Arc::new(Mutex::new(OutputTail::default()))
}

pub struct ChildProcessGuard {
    child: Arc<Mutex<Child>>,
    armed: bool,
}

impl ChildProcessGuard {
    pub fn new(child: Arc<Mutex<Child>>) -> Self {
        Self { child, armed: true }
    }

    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match self.child.lock() {
            Ok(mut child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
            Err(_) => {
                eprintln!("[download] child process lock poisoned while cleaning up failed start")
            }
        }
    }
}

pub struct PendingHistoryGuard {
    state: StateRefs,
    record_ids: Vec<String>,
    armed: bool,
}

impl PendingHistoryGuard {
    pub fn new(state: StateRefs, record_ids: Vec<String>) -> Self {
        Self {
            state,
            record_ids,
            armed: true,
        }
    }

    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for PendingHistoryGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        match self.state.history.lock() {
            Ok(mut history) => {
                history.retain(|record| !self.record_ids.contains(&record.id));
                if let Err(error) = write_json(&self.state.history_path, &*history) {
                    eprintln!("[download] failed to rollback pending history records: {error}");
                }
            }
            Err(_) => {
                eprintln!("[download] history-state lock poisoned while rolling back failed start")
            }
        }
    }
}

pub fn build_records(
    state: &AppState,
    request: &DownloadRequest,
    task_id: &str,
    created_at: &str,
) -> Result<Vec<DownloadRecord>, String> {
    let sources = match request.mode {
        SourceMode::Links => {
            if request.links.is_empty() {
                return Err("请至少输入一个消息链接。".into());
            }
            request.links.clone()
        }
        SourceMode::Json => {
            if request.files.is_empty() {
                return Err("请至少输入一个 JSON 文件路径。".into());
            }
            request.files.clone()
        }
        SourceMode::Raw => {
            if request.raw_args.trim().is_empty() {
                return Err("请输入 tdl 原始参数。".into());
            }
            vec![request.raw_args.trim().to_string()]
        }
        SourceMode::Chat => return Err("对话模式请使用对话下载命令。".into()),
    };

    let request_json = serde_json::to_value(request).ok();

    Ok(sources
        .into_iter()
        .map(|source| DownloadRecord {
            id: state.next_id("record"),
            task_id: task_id.to_string(),
            source,
            mode: request.mode,
            directory: request.directory.clone(),
            status: DownloadStatus::Downloading,
            created_at: created_at.to_string(),
            completed_at: None,
            error: None,
            error_category: None,
            error_hint: None,
            request: request_json.clone(),
        })
        .collect())
}

pub fn build_download_args(request: &DownloadRequest) -> Result<Vec<String>, String> {
    if request.mode == SourceMode::Raw {
        let mut args = split_args(&request.raw_args)?;
        if args
            .first()
            .map(|arg| arg.eq_ignore_ascii_case("tdl") || arg.eq_ignore_ascii_case("tdl.exe"))
            .unwrap_or(false)
        {
            args.remove(0);
        }
        if args.is_empty() {
            return Err("请输入 tdl 原始参数。".into());
        }
        return Ok(args);
    }
    if request.mode == SourceMode::Chat {
        return Err("对话模式请使用对话下载命令。".into());
    }

    let directory = request.directory.trim();
    if directory.is_empty() {
        return Err("请选择下载目录。".into());
    }

    let mut args = vec![
        "download".to_string(),
        "-d".to_string(),
        directory.to_string(),
        "-l".to_string(),
        request.limit.max(1).to_string(),
        "-t".to_string(),
        request.threads.max(1).to_string(),
    ];

    if request.pool > 0 {
        args.extend(["--pool".to_string(), request.pool.to_string()]);
    }

    match request.mode {
        SourceMode::Links => {
            if request.links.is_empty() {
                return Err("请至少输入一个消息链接。".into());
            }
            for link in &request.links {
                args.extend(["-u".to_string(), link.trim().to_string()]);
            }
        }
        SourceMode::Json => {
            if request.files.is_empty() {
                return Err("请至少输入一个 JSON 文件路径。".into());
            }
            for file in &request.files {
                args.extend(["-f".to_string(), file.trim().to_string()]);
            }
        }
        SourceMode::Raw => unreachable!(),
        SourceMode::Chat => return Err("对话模式请使用对话下载命令。".into()),
    }

    if request.group {
        args.push("--group".to_string());
    }
    push_csv_arg(&mut args, "-i", &request.include);
    push_csv_arg(&mut args, "-e", &request.exclude);
    if !request.template.trim().is_empty() {
        args.extend([
            "--template".to_string(),
            request.template.trim().to_string(),
        ]);
    }
    if request.skip_same {
        args.push("--skip-same".to_string());
    }
    if request.continue_last {
        args.push("--continue".to_string());
    }
    if request.restart {
        args.push("--restart".to_string());
    }
    if request.desc {
        args.push("--desc".to_string());
    }
    if request.takeout {
        args.push("--takeout".to_string());
    }
    if request.rewrite_ext {
        args.push("--rewrite-ext".to_string());
    }

    Ok(args)
}

fn push_csv_arg(args: &mut Vec<String>, flag: &str, value: &str) {
    let value = value.trim().trim_matches(',');
    if !value.is_empty() {
        args.extend([flag.to_string(), value.to_string()]);
    }
}

fn split_args(input: &str) -> Result<Vec<String>, String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;

    for ch in input.chars() {
        match ch {
            '"' | '\'' if quote == Some(ch) => quote = None,
            '"' | '\'' if quote.is_none() => quote = Some(ch),
            ch if ch.is_whitespace() && quote.is_none() => {
                if !current.is_empty() {
                    args.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }

    if quote.is_some() {
        return Err("原始参数中的引号没有闭合。".into());
    }

    if !current.is_empty() {
        args.push(current);
    }

    Ok(args)
}

/// 把子进程输出按 `\n` 或 `\r` 切成行,实时往前端推。
/// 单独处理是因为 tdl 的进度条只刷 `\r` 不换行,
/// 标准的 `BufRead::lines()` 会把整段进度全卡在缓冲区里。
pub fn spawn_output_reader<R>(
    app: AppHandle,
    task_id: String,
    stream: R,
    output_tail: Option<SharedOutputTail>,
) -> thread::JoinHandle<()>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut reader = BufReader::new(stream);
        let mut pending = Vec::with_capacity(512);
        let mut throttle = OutputThrottle::default();

        loop {
            let buf = match reader.fill_buf() {
                Ok([]) => break,
                Ok(slice) => slice,
                Err(error) => {
                    emit_line(
                        &app,
                        &task_id,
                        format!("读取 tdl 输出失败: {error}"),
                        None,
                        None,
                        output_tail.as_ref(),
                    );
                    break;
                }
            };

            let consumed = buf.len();
            for &byte in buf {
                match byte {
                    b'\n' | b'\r' => flush_line(
                        &app,
                        &task_id,
                        &mut pending,
                        &mut throttle,
                        output_tail.as_ref(),
                    ),
                    _ => pending.push(byte),
                }
            }
            reader.consume(consumed);
        }

        // 进程结束时把残留输出也吐出去,避免最后一行被吞。
        if !pending.is_empty() {
            flush_line_inner(
                &app,
                &task_id,
                &mut pending,
                &mut throttle,
                true,
                output_tail.as_ref(),
            );
        }
    })
}

fn flush_line(
    app: &AppHandle,
    task_id: &str,
    pending: &mut Vec<u8>,
    throttle: &mut OutputThrottle,
    output_tail: Option<&SharedOutputTail>,
) {
    flush_line_inner(app, task_id, pending, throttle, false, output_tail);
}

fn flush_line_inner(
    app: &AppHandle,
    task_id: &str,
    pending: &mut Vec<u8>,
    throttle: &mut OutputThrottle,
    force: bool,
    output_tail: Option<&SharedOutputTail>,
) {
    if pending.is_empty() {
        return;
    }
    let raw = String::from_utf8_lossy(pending).to_string();
    pending.clear();

    let line = strip_ansi(&raw).trim().to_string();
    if line.is_empty() {
        return;
    }

    let progress = parse_progress(&line);
    let file_progress = parse_file_progress(&line);
    if throttle.should_emit(progress, file_progress.as_ref(), force) {
        emit_line(app, task_id, line, progress, file_progress, output_tail);
    } else if let Some(output_tail) = output_tail {
        if let Ok(mut output_tail) = output_tail.lock() {
            output_tail.push(&line);
        }
    }
}

#[derive(Debug)]
struct OutputThrottle {
    generic_last_emit: Instant,
    emitted_any_generic_progress: bool,
    file_last_emit: HashMap<String, Instant>,
}

impl Default for OutputThrottle {
    fn default() -> Self {
        Self {
            generic_last_emit: Instant::now() - OUTPUT_THROTTLE_INTERVAL,
            emitted_any_generic_progress: false,
            file_last_emit: HashMap::new(),
        }
    }
}

impl OutputThrottle {
    fn should_emit(
        &mut self,
        progress: Option<f64>,
        file_progress: Option<&DownloadFileProgress>,
        force: bool,
    ) -> bool {
        if force {
            self.record_emit(progress, file_progress);
            return true;
        }
        if progress.is_none() && file_progress.is_none() {
            return true;
        }

        let now = Instant::now();
        if let Some(file_progress) = file_progress {
            let done = file_progress.done || file_progress.progress >= 99.9;
            let should_emit = done
                || self
                    .file_last_emit
                    .get(&file_progress.key)
                    .map(|last_emit| now.duration_since(*last_emit) >= OUTPUT_THROTTLE_INTERVAL)
                    .unwrap_or(true);
            if should_emit {
                self.record_emit(progress, Some(file_progress));
                return true;
            }
            return false;
        }

        let done = progress.is_some_and(|value| value >= 99.9);
        if !self.emitted_any_generic_progress
            || done
            || now.duration_since(self.generic_last_emit) >= OUTPUT_THROTTLE_INTERVAL
        {
            self.record_emit(progress, None);
            return true;
        }
        false
    }

    fn record_emit(&mut self, progress: Option<f64>, file_progress: Option<&DownloadFileProgress>) {
        let now = Instant::now();
        if progress.is_some() && file_progress.is_none() {
            self.emitted_any_generic_progress = true;
            self.generic_last_emit = now;
        }
        if let Some(file_progress) = file_progress {
            self.file_last_emit.insert(file_progress.key.clone(), now);
        }
    }
}

fn emit_line(
    app: &AppHandle,
    task_id: &str,
    line: String,
    progress: Option<f64>,
    file_progress: Option<DownloadFileProgress>,
    output_tail: Option<&SharedOutputTail>,
) {
    if let Some(output_tail) = output_tail {
        if let Ok(mut output_tail) = output_tail.lock() {
            output_tail.push(&line);
        }
    }

    let _ = app.emit(
        "download-event",
        DownloadEvent {
            task_id: task_id.to_string(),
            kind: DownloadEventKind::Output,
            line: Some(line),
            progress,
            file_progress,
            status: None,
            message: None,
            record_ids: Vec::new(),
            completed_at: None,
            error: None,
            error_category: None,
            error_hint: None,
        },
    );
}

#[derive(Debug, Clone)]
pub struct DownloadRetrySpec {
    pub tdl_path: PathBuf,
    pub args: Vec<String>,
}

/// 代理模式下对过高的并发参数做安全上限保护，避免大量连接被本地代理中止触发 gotd/td panic。
pub fn stabilize_proxy_download_args(mut args: Vec<String>) -> (Vec<String>, bool) {
    let has_proxy = args
        .iter()
        .any(|arg| arg == "--proxy" || arg.starts_with("--proxy="));
    if !has_proxy {
        return (args, false);
    }

    let mut adjusted = false;
    adjusted |= clamp_numeric_flag(&mut args, "-l", 4);
    adjusted |= clamp_numeric_flag(&mut args, "--limit", 4);
    adjusted |= clamp_numeric_flag(&mut args, "-t", 8);
    adjusted |= clamp_numeric_flag(&mut args, "--threads", 8);
    adjusted |= clamp_numeric_flag(&mut args, "--pool", 8);
    (args, adjusted)
}

fn clamp_numeric_flag(args: &mut [String], flag: &str, max_val: u8) -> bool {
    let mut changed = false;
    let prefix = format!("{flag}=");
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == flag {
            if let Some(val_slot) = args.get_mut(idx + 1) {
                if let Ok(parsed) = val_slot.parse::<u8>() {
                    if parsed > max_val {
                        *val_slot = max_val.to_string();
                        changed = true;
                    }
                }
            }
            idx += 2;
            continue;
        }
        if let Some(raw_val) = args[idx].strip_prefix(&prefix) {
            if let Ok(parsed) = raw_val.parse::<u8>() {
                if parsed > max_val {
                    args[idx] = format!("{prefix}{max_val}");
                    changed = true;
                }
            }
        }
        idx += 1;
    }
    changed
}

fn build_retry_args(base_args: &[String], retry_index: usize) -> Vec<String> {
    let mut args = base_args.to_vec();
    let (max_limit, max_threads, max_pool) = match retry_index {
        1 => (2, 4, 4),
        2 => (2, 2, 4),
        _ => (1, 2, 2),
    };
    clamp_numeric_flag(&mut args, "-l", max_limit);
    clamp_numeric_flag(&mut args, "--limit", max_limit);
    clamp_numeric_flag(&mut args, "-t", max_threads);
    clamp_numeric_flag(&mut args, "--threads", max_threads);
    clamp_numeric_flag(&mut args, "--pool", max_pool);

    let has_takeout = args
        .iter()
        .any(|arg| arg == "--takeout" || arg.starts_with("--takeout="));
    if !has_takeout {
        args.push("--takeout".to_string());
    }
    let has_continue_or_restart = args.iter().any(|arg| {
        arg == "--continue"
            || arg == "--restart"
            || arg.starts_with("--continue=")
            || arg.starts_with("--restart=")
    });
    if !has_continue_or_restart {
        args.push("--continue".to_string());
    }
    args
}

fn is_retryable_download_failure(exit_code: Option<i32>, output_detail: Option<&str>) -> bool {
    let lower = output_detail.unwrap_or("").to_ascii_lowercase();
    for fatal in [
        "not authorized",
        "unknown flag",
        "no urls or files provided",
        "permission denied",
        "access is denied",
        "invalid url",
        "no such file",
    ] {
        if lower.contains(fatal) {
            return false;
        }
    }
    if exit_code == Some(2) {
        return true;
    }
    for transient in [
        "panic:",
        "errgroup",
        "eof",
        "wsasend",
        "wsarecv",
        "connection",
        "timeout",
        "context deadline",
        "broken pipe",
        "reset by peer",
        "redirect to cdn",
        "engine was closed",
        "flood",
    ] {
        if lower.contains(transient) {
            return true;
        }
    }
    false
}

pub struct ProcessMonitorArgs {
    pub app: AppHandle,
    pub state: StateRefs,
    pub task_id: String,
    pub record_ids: Vec<String>,
    pub child: Arc<Mutex<Child>>,
    pub cleanup_file: Option<PathBuf>,
    pub output_tail: SharedOutputTail,
    pub output_join_handles: Vec<thread::JoinHandle<()>>,
    pub database_guard: TdlDatabaseGuard,
    pub retry_spec: Option<DownloadRetrySpec>,
}

fn is_task_cancelled(state: &StateRefs, task_id: &str) -> bool {
    state
        .cancelled
        .lock()
        .map(|cancelled| cancelled.contains(task_id))
        .unwrap_or(false)
}

fn sleep_with_cancel_check(state: &StateRefs, task_id: &str, total: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < total {
        if is_task_cancelled(state, task_id) {
            return true;
        }
        thread::sleep(Duration::from_millis(180));
    }
    is_task_cancelled(state, task_id)
}

pub fn spawn_process_monitor(args: ProcessMonitorArgs) {
    thread::spawn(move || {
        let ProcessMonitorArgs {
            app,
            state,
            task_id,
            record_ids,
            mut child,
            cleanup_file,
            mut output_tail,
            mut output_join_handles,
            database_guard,
            retry_spec,
        } = args;
        let _database_guard = database_guard;

        let mut attempt: usize = 0;
        let exit_code = loop {
            let current_exit = loop {
                let status = {
                    let mut child = match child.lock() {
                        Ok(child) => child,
                        Err(_) => {
                            eprintln!("[download] child process lock poisoned for task {task_id}");
                            break None;
                        }
                    };
                    child.try_wait()
                };

                match status {
                    Ok(Some(status)) => break status.code(),
                    Ok(None) => thread::sleep(Duration::from_millis(180)),
                    Err(_) => break None,
                }
            };

            let _ = output_join_handles
                .into_iter()
                .map(|handle| handle.join())
                .collect::<Vec<_>>();
            output_join_handles = Vec::new();

            if current_exit == Some(0) || is_task_cancelled(&state, &task_id) {
                break current_exit;
            }

            let detail_snapshot = output_tail.lock().ok().and_then(|tail| tail.joined());
            let Some(spec) = retry_spec.as_ref() else {
                break current_exit;
            };
            if attempt >= MAX_TRANSIENT_RETRIES
                || !is_retryable_download_failure(current_exit, detail_snapshot.as_deref())
            {
                break current_exit;
            }

            attempt += 1;
            let backoff_secs = (attempt as u64) * 2;
            let exit_label = current_exit
                .map(|code| code.to_string())
                .unwrap_or_else(|| "未知".to_string());
            emit_line(
                &app,
                &task_id,
                format!(
                    "检测到 tdl 异常中断 (退出码: {exit_label})，{backoff_secs} 秒后自动降低并发并启用 Takeout 重试 ({attempt}/{MAX_TRANSIENT_RETRIES})..."
                ),
                None,
                None,
                None,
            );

            if sleep_with_cancel_check(&state, &task_id, Duration::from_secs(backoff_secs)) {
                break current_exit;
            }

            let next_args = build_retry_args(&spec.args, attempt);
            let mut command = Command::new(&spec.tdl_path);
            apply_hidden_process_flags(&mut command);
            command
                .args(&next_args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(Stdio::null());

            let mut next_child = match command.spawn() {
                Ok(spawned) => spawned,
                Err(error) => {
                    emit_line(
                        &app,
                        &task_id,
                        format!("自动重试启动 tdl 失败: {error}"),
                        None,
                        None,
                        Some(&output_tail),
                    );
                    break current_exit;
                }
            };
            attach_child_to_kill_on_close_job(&next_child);

            let stdout = next_child.stdout.take();
            let stderr = next_child.stderr.take();
            let next_child = Arc::new(Mutex::new(next_child));
            if let Ok(mut running) = state.running.lock() {
                running.insert(task_id.clone(), Arc::clone(&next_child));
            }
            if is_task_cancelled(&state, &task_id) {
                if let Ok(mut c) = next_child.lock() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                break current_exit;
            }

            output_tail = shared_output_tail();
            if let Some(stream) = stdout {
                output_join_handles.push(spawn_output_reader(
                    app.clone(),
                    task_id.clone(),
                    stream,
                    Some(Arc::clone(&output_tail)),
                ));
            }
            if let Some(stream) = stderr {
                output_join_handles.push(spawn_output_reader(
                    app.clone(),
                    task_id.clone(),
                    stream,
                    Some(Arc::clone(&output_tail)),
                ));
            }
            child = next_child;
        };

        let cancelled = match state.cancelled.lock() {
            Ok(mut cancelled) => cancelled.remove(&task_id),
            Err(_) => {
                eprintln!("[download] cancelled-state lock poisoned for task {task_id}");
                false
            }
        };

        match state.running.lock() {
            Ok(mut running) => {
                running.remove(&task_id);
            }
            Err(_) => eprintln!("[download] running-state lock poisoned for task {task_id}"),
        }
        if let Some(path) = cleanup_file {
            let _ = fs::remove_file(path);
        }

        let output_detail = output_tail.lock().ok().and_then(|tail| tail.joined());
        let (status, message, error) = if cancelled {
            (
                DownloadStatus::Cancelled,
                "下载已取消".to_string(),
                Some("用户取消下载".to_string()),
            )
        } else if exit_code == Some(0) {
            (DownloadStatus::Completed, "下载完成".to_string(), None)
        } else {
            let exit_detail = exit_code
                .map(|code| format!("下载失败 (退出码: {code})"))
                .unwrap_or_else(|| "下载失败,未能获取退出码".to_string());
            let detail = output_detail
                .filter(|detail| !detail.trim().is_empty())
                .map(|detail| format!("{exit_detail}\n{detail}"))
                .unwrap_or(exit_detail);
            (DownloadStatus::Failed, detail.clone(), Some(detail))
        };

        let classified_error = error.as_deref().map(ClassifiedError::from_message);
        let error_category = classified_error.as_ref().map(|error| error.category);
        let error_hint = classified_error.as_ref().map(|error| error.message.clone());
        let completed_at = Utc::now().to_rfc3339();
        match state.history.lock() {
            Ok(mut history) => {
                for record in history.iter_mut() {
                    if record_ids.contains(&record.id) {
                        record.status = status;
                        record.completed_at = Some(completed_at.clone());
                        record.error = error.clone();
                        record.error_category = error_category;
                        record.error_hint = error_hint.clone();
                    }
                }
                if let Err(error) = write_json(&state.history_path, &*history) {
                    eprintln!("[download] failed to persist history for task {task_id}: {error}");
                }
            }
            Err(_) => eprintln!("[download] history-state lock poisoned for task {task_id}"),
        }

        let _ = app.emit(
            "download-event",
            DownloadEvent {
                task_id,
                kind: DownloadEventKind::Complete,
                line: None,
                progress: None,
                file_progress: None,
                status: Some(status),
                message: Some(message),
                record_ids,
                completed_at: Some(completed_at),
                error,
                error_category,
                error_hint,
            },
        );
    });
}

fn parse_file_progress(line: &str) -> Option<DownloadFileProgress> {
    for (span, progress) in percent_spans(line) {
        let name = clean_progress_label(&line[..span.start]);
        if name.is_empty() || is_generic_progress_label(&name) {
            continue;
        }

        let key = progress_key(&name);
        if key.is_empty() {
            continue;
        }

        return Some(DownloadFileProgress {
            key,
            name,
            progress: progress.clamp(0.0, 100.0),
            done: progress >= 99.9 || line.to_ascii_lowercase().contains("done"),
        });
    }

    None
}

fn percent_spans(line: &str) -> Vec<(std::ops::Range<usize>, f64)> {
    let bytes = line.as_bytes();
    let mut spans = Vec::new();

    for (idx, ch) in line.char_indices() {
        if ch != '%' {
            continue;
        }
        let mut start = idx;
        while start > 0 {
            let prev = bytes[start - 1];
            if prev.is_ascii_digit() || prev == b'.' {
                start -= 1;
            } else {
                break;
            }
        }
        if start == idx {
            continue;
        }
        if let Ok(value) = line[start..idx].parse::<f64>() {
            spans.push((start..idx, value));
        }
    }

    spans
}

fn clean_progress_label(prefix: &str) -> String {
    let mut label = prefix.trim();
    if let Some(index) = label.rfind('[') {
        label = &label[..index];
    }
    if let Some(index) = label.rfind('|') {
        label = &label[..index];
    }

    let label = label
        .trim_matches(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '[' | ']'
                        | '|'
                        | ':'
                        | '.'
                        | '#'
                        | '<'
                        | '>'
                        | '='
                        | '-'
                        | '_'
                        | '*'
                        | '░'
                        | '▒'
                        | '▓'
                        | '█'
                        | '▏'
                        | '▎'
                        | '▍'
                        | '▌'
                        | '▋'
                        | '▊'
                        | '▉'
                )
        })
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");

    strip_progress_status_prefixes(&label)
}

fn strip_progress_status_prefixes(label: &str) -> String {
    let mut words = label.split_whitespace().collect::<Vec<_>>();
    while words.len() > 1 && is_progress_status_word(words[0]) {
        words.remove(0);
    }
    words.join(" ")
}

fn is_progress_status_word(word: &str) -> bool {
    matches!(
        word.trim_matches(|ch: char| !ch.is_ascii_alphanumeric())
            .to_ascii_lowercase()
            .as_str(),
        "download" | "downloading" | "downloaded" | "progress" | "file" | "media"
    )
}

fn is_generic_progress_label(label: &str) -> bool {
    let normalized = progress_key(label);
    matches!(
        normalized.as_str(),
        "download"
            | "downloading"
            | "downloaded"
            | "progress"
            | "total"
            | "all"
            | "file"
            | "media"
            | "cpu"
            | "mem"
            | "memory"
            | "ram"
    )
}

fn progress_key(label: &str) -> String {
    label
        .to_ascii_lowercase()
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect::<String>()
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_request() -> DownloadRequest {
        DownloadRequest {
            mode: SourceMode::Links,
            directory: "D:/Downloads".into(),
            links: vec!["https://t.me/foo/1".into()],
            files: vec![],
            raw_args: String::new(),
            limit: 4,
            threads: 4,
            pool: 8,
            group: true,
            include: String::new(),
            exclude: String::new(),
            template: String::new(),
            skip_same: true,
            continue_last: false,
            restart: false,
            desc: false,
            takeout: false,
            rewrite_ext: false,
        }
    }

    #[test]
    fn builds_links_args() {
        let args = build_download_args(&base_request()).unwrap();
        assert_eq!(args[0], "download");
        assert!(args.contains(&"-u".to_string()));
        assert!(args.contains(&"--group".to_string()));
        assert!(args.contains(&"--skip-same".to_string()));
    }

    #[test]
    fn rejects_empty_directory_for_links() {
        let mut req = base_request();
        req.directory = "  ".into();
        assert!(build_download_args(&req).is_err());
    }

    #[test]
    fn raw_strips_leading_tdl() {
        let mut req = base_request();
        req.mode = SourceMode::Raw;
        req.raw_args = "tdl download -u https://t.me/foo/1".into();
        let args = build_download_args(&req).unwrap();
        assert_eq!(args[0], "download");
    }

    #[test]
    fn split_args_handles_quotes() {
        let args = split_args("--template \"a b c\" --foo bar").unwrap();
        assert_eq!(args, vec!["--template", "a b c", "--foo", "bar"]);
    }

    #[test]
    fn split_args_rejects_unclosed_quote() {
        assert!(split_args("--template \"oops").is_err());
    }

    #[test]
    fn parses_file_progress_label() {
        let progress = parse_file_progress("video file.mp4 [=====>] 42.5% 1.2 MiB/s").unwrap();
        assert_eq!(progress.name, "video file.mp4");
        assert_eq!(progress.progress, 42.5);
        assert!(!progress.done);
    }

    #[test]
    fn marks_file_progress_done() {
        let progress = parse_file_progress("archive.zip |████| 100% done").unwrap();
        assert_eq!(progress.name, "archive.zip");
        assert!(progress.done);
    }

    #[test]
    fn ignores_generic_progress_label() {
        assert!(parse_file_progress("downloading 12%").is_none());
        assert!(parse_file_progress("total 73%").is_none());
        assert!(parse_file_progress("CPU 12%").is_none());
        assert!(parse_file_progress("Memory: 42%").is_none());
        assert!(parse_file_progress("RAM 38%").is_none());
    }

    #[test]
    fn parses_file_progress_before_total_progress() {
        let progress = parse_file_progress("video.mp4 42% total 73%").unwrap();
        assert_eq!(progress.name, "video.mp4");
        assert_eq!(progress.progress, 42.0);
    }

    #[test]
    fn strips_progress_status_prefix_from_file_label() {
        let progress = parse_file_progress("Downloading video.mp4 [=====>] 42%").unwrap();
        assert_eq!(progress.name, "video.mp4");
        assert_eq!(progress.key, "video-mp4");
    }

    #[test]
    fn distinct_file_progress_labels_get_distinct_keys() {
        let first = parse_file_progress("first.mp4 12%").unwrap();
        let second = parse_file_progress("second.mp4 12%").unwrap();
        assert_ne!(first.key, second.key);
    }

    #[test]
    fn throttle_emits_first_update_for_each_file_key() {
        let mut throttle = OutputThrottle::default();
        let first = DownloadFileProgress {
            key: "first".into(),
            name: "first.mp4".into(),
            progress: 10.0,
            done: false,
        };
        let second = DownloadFileProgress {
            key: "second".into(),
            name: "second.mp4".into(),
            progress: 10.0,
            done: false,
        };

        assert!(throttle.should_emit(Some(10.0), Some(&first), false));
        assert!(throttle.should_emit(Some(10.0), Some(&second), false));
    }

    #[test]
    fn throttle_suppresses_repeated_updates_for_same_file_key() {
        let mut throttle = OutputThrottle::default();
        let first = DownloadFileProgress {
            key: "first".into(),
            name: "first.mp4".into(),
            progress: 10.0,
            done: false,
        };
        let repeated = DownloadFileProgress {
            key: "first".into(),
            name: "first.mp4".into(),
            progress: 12.0,
            done: false,
        };

        assert!(throttle.should_emit(Some(10.0), Some(&first), false));
        assert!(!throttle.should_emit(Some(12.0), Some(&repeated), false));
    }

    #[test]
    fn throttle_always_emits_done_file_update() {
        let mut throttle = OutputThrottle::default();
        let first = DownloadFileProgress {
            key: "first".into(),
            name: "first.mp4".into(),
            progress: 10.0,
            done: false,
        };
        let done = DownloadFileProgress {
            key: "first".into(),
            name: "first.mp4".into(),
            progress: 100.0,
            done: true,
        };

        assert!(throttle.should_emit(Some(10.0), Some(&first), false));
        assert!(throttle.should_emit(Some(100.0), Some(&done), false));
    }

    #[test]
    fn stabilizes_high_concurrency_under_proxy() {
        let args = vec![
            "--ns".into(),
            "default".into(),
            "--proxy".into(),
            "http://127.0.0.1:20800".into(),
            "download".into(),
            "-l".into(),
            "16".into(),
            "-t".into(),
            "16".into(),
            "--pool".into(),
            "32".into(),
        ];
        let (stabilized, adjusted) = stabilize_proxy_download_args(args);
        assert!(adjusted);
        assert_eq!(
            stabilized,
            vec![
                "--ns",
                "default",
                "--proxy",
                "http://127.0.0.1:20800",
                "download",
                "-l",
                "4",
                "-t",
                "8",
                "--pool",
                "8",
            ]
        );
    }

    #[test]
    fn retry_args_step_down_and_enable_takeout_and_continue() {
        let base = vec![
            "--proxy".into(),
            "http://127.0.0.1:20800".into(),
            "download".into(),
            "-l".into(),
            "4".into(),
            "-t".into(),
            "8".into(),
            "--pool".into(),
            "8".into(),
        ];
        let retry1 = build_retry_args(&base, 1);
        assert!(retry1.contains(&"--takeout".to_string()));
        assert!(retry1.contains(&"--continue".to_string()));
        assert!(retry1.windows(2).any(|w| w == ["-t", "4"]));
        assert!(retry1.windows(2).any(|w| w == ["--pool", "4"]));

        let retry3 = build_retry_args(&base, 3);
        assert!(retry3.windows(2).any(|w| w == ["-l", "1"]));
        assert!(retry3.windows(2).any(|w| w == ["-t", "2"]));
        assert!(retry3.windows(2).any(|w| w == ["--pool", "2"]));
    }

    #[test]
    fn classifies_go_panic_as_retryable_and_auth_error_as_fatal() {
        assert!(is_retryable_download_failure(
            Some(2),
            Some("golang.org/x/sync@v0.22.0/errgroup/errgroup.go:78 +0x95")
        ));
        assert!(!is_retryable_download_failure(
            Some(1),
            Some("not authorized: please run tdl login")
        ));
    }
}
