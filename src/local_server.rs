use anyhow::{anyhow, bail, Context, Result};
use std::env;
use std::ffi::OsString;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum LocalServerKind {
    BundledExe {
        exe: PathBuf,
        workdir: Option<PathBuf>,
    },
    Python {
        python: PathBuf,
        repo: PathBuf,
        label: String,
    },
}

impl LocalServerKind {
    pub fn describe(&self) -> String {
        match self {
            LocalServerKind::BundledExe { exe, .. } => {
                format!("server.exe — {}", exe.display())
            }
            LocalServerKind::Python { python: _, repo, label } => {
                format!("{label} — {}", repo.display())
            }
        }
    }

    pub fn command(&self) -> Command {
        match self {
            LocalServerKind::BundledExe { exe, workdir } => {
                let mut cmd = Command::new(exe);
                if let Some(dir) = workdir {
                    cmd.current_dir(dir);
                }
                cmd
            }
            LocalServerKind::Python { python, repo, .. } => {
                let mut cmd = Command::new(python);
                cmd.arg("main.py").current_dir(repo);
                cmd
            }
        }
    }
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    for dir in env::split_paths(&path) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn candidate_roots(repo_override: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(path) = repo_override {
        roots.push(path.to_path_buf());
    }
    if let Ok(path) = env::var("OFPS_REPO") {
        roots.push(PathBuf::from(path));
    }
    if let Ok(exe) = env::current_exe() {
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..5 {
            let Some(current) = dir else { break };
            roots.push(current.clone());
            dir = current.parent().map(Path::to_path_buf);
        }
    }
    if let Ok(cwd) = env::current_dir() {
        let mut current = Some(cwd);
        for _ in 0..4 {
            let Some(dir) = current else { break };
            roots.push(dir.clone());
            current = dir.parent().map(Path::to_path_buf);
        }
    }
    let mut unique = Vec::new();
    for root in roots {
        if !unique.contains(&root) {
            unique.push(root);
        }
    }
    unique
}

fn looks_like_repo(path: &Path) -> bool {
    path.join("main.py").is_file() && path.join("requirements-server.txt").is_file()
}

fn find_bundled(roots: &[PathBuf], override_exe: Option<&Path>) -> Option<LocalServerKind> {
    let mut candidates = Vec::new();
    if let Some(exe) = override_exe {
        if exe.is_file() {
            candidates.push(exe.to_path_buf());
        }
    }
    for root in roots {
        candidates.push(root.join("server.exe"));
        candidates.push(root.join("dist").join("server").join("server.exe"));
        candidates.push(root.join("dist").join("server.exe"));
        candidates.push(root.join("launcher").join("server.exe"));
    }
    for exe in candidates {
        if exe.is_file() {
            let workdir = exe
                .parent()
                .filter(|dir| dir.join("resources").is_dir() || dir.join("player.db").exists())
                .map(Path::to_path_buf);
            return Some(LocalServerKind::BundledExe { exe, workdir });
        }
    }
    None
}

fn python_candidates(repo: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    let venv_python = if cfg!(windows) {
        repo.join("venv").join("Scripts").join("python.exe")
    } else {
        repo.join("venv").join("bin").join("python")
    };
    if venv_python.is_file() {
        out.push((venv_python, "venv".into()));
    }
    for name in ["python3", "python", "python3.exe", "python.exe"] {
        if let Some(path) = find_in_path(name) {
            out.push((path, name.into()));
        }
    }
    out
}

/// Auto-detect a runnable local server. Prefers a bundled `server.exe`, then a
/// Python interpreter next to a valid of-ps repo.
pub fn detect(repo_override: Option<&Path>, exe_override: Option<&Path>) -> Option<LocalServerKind> {
    let roots = candidate_roots(repo_override);
    if let Some(bundled) = find_bundled(&roots, exe_override) {
        return Some(bundled);
    }
    for repo in &roots {
        if !looks_like_repo(repo) {
            continue;
        }
        if let Some((python, label)) = python_candidates(repo).into_iter().next() {
            return Some(LocalServerKind::Python {
                python,
                repo: repo.clone(),
                label,
            });
        }
    }
    None
}

pub fn detect_repo(repo_override: Option<&Path>) -> Option<PathBuf> {
    candidate_roots(repo_override)
        .into_iter()
        .find(|path| looks_like_repo(path))
}

#[derive(Debug, Clone)]
pub struct LocalServerExit {
    pub code: Option<i32>,
    pub message: String,
}

pub struct RunningLocalServer {
    pub child: Arc<Mutex<Option<Child>>>,
    pub stop_flag: Arc<AtomicBool>,
    pub log_rx: Receiver<String>,
    pub exit_rx: Receiver<LocalServerExit>,
    worker: Option<JoinHandle<()>>,
}

impl RunningLocalServer {
    pub fn start(kind: &LocalServerKind) -> Result<Self> {
        let mut command = kind.command();
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("PYTHONUNBUFFERED", OsString::from("1"))
            .env("PYTHONIOENCODING", OsString::from("utf-8"));

        let mut child = command
            .spawn()
            .with_context(|| format!("failed to start {}", kind.describe()))?;
        let stdout = child
            .stdout
            .take()
            .context("failed to capture local server stdout")?;
        let stderr = child
            .stderr
            .take()
            .context("failed to capture local server stderr")?;

        let (log_tx, log_rx): (Sender<String>, Receiver<String>) = mpsc::channel();
        spawn_log_reader(stdout, log_tx.clone());
        spawn_log_reader(stderr, log_tx);

        let child_shared = Arc::new(Mutex::new(Some(child)));
        let stop_flag = Arc::new(AtomicBool::new(false));
        let (exit_tx, exit_rx) = mpsc::channel();

        let worker_child = child_shared.clone();
        let worker_flag = stop_flag.clone();
        let worker = thread::spawn(move || loop {
            let mut guard = match worker_child.lock() {
                Ok(guard) => guard,
                Err(_) => break,
            };
            let Some(child) = guard.as_mut() else { break };

            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = exit_tx.send(LocalServerExit {
                        code: status.code(),
                        message: "local server exited".into(),
                    });
                    break;
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = exit_tx.send(LocalServerExit {
                        code: None,
                        message: format!("failed to poll local server: {err}"),
                    });
                    break;
                }
            }
            drop(guard);
            if worker_flag.load(Ordering::Relaxed) {
                if let Ok(mut guard) = worker_child.lock() {
                    if let Some(child) = guard.as_mut() {
                        let _ = child.kill();
                    }
                }
            }
            thread::sleep(Duration::from_millis(300));
        });

        Ok(Self {
            child: child_shared,
            stop_flag,
            log_rx,
            exit_rx,
            worker: Some(worker),
        })
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Ok(mut guard) = self.child.lock() {
            if let Some(child) = guard.as_mut() {
                let _ = child.kill();
            }
        }
    }
}

impl Drop for RunningLocalServer {
    fn drop(&mut self) {
        self.stop();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn spawn_log_reader<R: std::io::Read + Send + 'static>(reader: R, tx: Sender<String>) {
    let reader = std::io::BufReader::new(reader);
    thread::spawn(move || {
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(err) => {
                    let _ = tx.send(format!("[log error] {err}"));
                    break;
                }
            }
        }
    });
}

pub fn validate_repo(repo: Option<&Path>) -> Result<PathBuf> {
    let path = repo
        .map(Path::to_path_buf)
        .or_else(|| detect_repo(None))
        .ok_or_else(|| anyhow!("repo folder not found"))?;
    if !looks_like_repo(&path) {
        bail!("not an of-ps repo: {}", path.display());
    }
    Ok(path)
}
