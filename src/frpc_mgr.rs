use crate::config::{atomic_write_bytes, FrpcConfig};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelStatus {
    Stopped,
    Starting,
    Connected,
    Error(String),
}

pub struct FrpcManager {
    pub status: Arc<Mutex<TunnelStatus>>,
    child: Arc<Mutex<Option<Child>>>,
    log_fn: Arc<dyn Fn(&str) + Send + Sync>,
}

impl FrpcManager {
    pub fn new(log_fn: Arc<dyn Fn(&str) + Send + Sync>) -> Self {
        Self {
            status: Arc::new(Mutex::new(TunnelStatus::Stopped)),
            child: Arc::new(Mutex::new(None)),
            log_fn,
        }
    }

    pub fn get_status(&self) -> TunnelStatus {
        self.status.lock().unwrap().clone()
    }

    pub fn start(&self, cfg: &FrpcConfig, local_port: u16, data_dir: &Path) -> Result<(), String> {
        self.stop();

        if !cfg.enabled {
            *self.status.lock().unwrap() = TunnelStatus::Stopped;
            return Ok(());
        }

        let mut frpc_exe = Path::new(cfg.frpc_path.trim()).to_path_buf();
        if !frpc_exe.is_file() {
            if let Ok(exe) = std::env::current_exe() {
                if let Some(dir) = exe.parent() {
                    let local_frps = dir.join("frps").join("frpc.exe");
                    let local_root = dir.join("frpc.exe");
                    if local_frps.is_file() {
                        frpc_exe = local_frps;
                    } else if local_root.is_file() {
                        frpc_exe = local_root;
                    }
                }
            }
        }
        if !frpc_exe.exists() {
            let msg = format!("找不到 frpc.exe：{}", cfg.frpc_path);
            *self.status.lock().unwrap() = TunnelStatus::Error(msg.clone());
            return Err(msg);
        }

        let toml_content = format!(
            "serverAddr = {:?}\nserverPort = {}\n\nauth.method = \"token\"\nauth.token = {:?}\ntransport.tls.enable = true\n\n[[proxies]]\nname = {:?}\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = {}\nremotePort = {}\ntransport.useEncryption = true\ntransport.useCompression = true\n",
            cfg.server_addr.trim(),
            cfg.server_port,
            cfg.auth_token,
            cfg.proxy_name.trim(),
            local_port,
            cfg.remote_port,
        );
        let toml_path = data_dir.join("frpc.generated.toml");
        atomic_write_bytes(&toml_path, toml_content.as_bytes())?;

        *self.status.lock().unwrap() = TunnelStatus::Starting;
        (self.log_fn)(&format!(
            "[frpc] 正在连接 {}:{} (本地 {} -> 远程 {})",
            cfg.server_addr, cfg.server_port, local_port, cfg.remote_port
        ));

        let mut cmd = Command::new(frpc_exe);
        cmd.arg("-c")
            .arg(&toml_path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().map_err(|e| {
            let msg = format!("启动 frpc 失败：{e}");
            *self.status.lock().unwrap() = TunnelStatus::Error(msg.clone());
            msg
        })?;

        if let Some(stdout) = child.stdout.take() {
            let status_ref = Arc::clone(&self.status);
            let log_ref = Arc::clone(&self.log_fn);
            std::thread::spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines().map_while(Result::ok) {
                    if line.contains("start proxy success") {
                        *status_ref.lock().unwrap() = TunnelStatus::Connected;
                    } else if line.contains("login to server failed") || line.contains("[E]") {
                        *status_ref.lock().unwrap() = TunnelStatus::Error(line.clone());
                    }
                    (log_ref)(&format!("[frpc] {line}"));
                }
            });
        }

        if let Some(stderr) = child.stderr.take() {
            let status_ref = Arc::clone(&self.status);
            let log_ref = Arc::clone(&self.log_fn);
            std::thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines().map_while(Result::ok) {
                    *status_ref.lock().unwrap() = TunnelStatus::Error(line.clone());
                    (log_ref)(&format!("[frpc:err] {line}"));
                }
            });
        }

        *self.child.lock().unwrap() = Some(child);

        // Watcher thread for process exit
        let child_ref = Arc::clone(&self.child);
        let status_ref = Arc::clone(&self.status);
        let log_ref = Arc::clone(&self.log_fn);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_millis(600));
            let mut guard = child_ref.lock().unwrap();
            let Some(proc) = guard.as_mut() else {
                break;
            };
            match proc.try_wait() {
                Ok(Some(code)) => {
                    *guard = None;
                    let msg = format!("frpc 已退出（{code}）");
                    *status_ref.lock().unwrap() = if code.success() {
                        TunnelStatus::Stopped
                    } else {
                        TunnelStatus::Error(msg.clone())
                    };
                    (log_ref)(&format!("[frpc] {msg}"));
                    break;
                }
                Ok(None) => {}
                Err(_) => break,
            }
        });

        Ok(())
    }

    pub fn stop(&self) {
        let mut guard = self.child.lock().unwrap();
        if let Some(mut child) = guard.take() {
            let _ = child.kill();
            let _ = child.wait();
            (self.log_fn)("[frpc] 隧道已停止");
        }
        *self.status.lock().unwrap() = TunnelStatus::Stopped;
    }
}

impl Drop for FrpcManager {
    fn drop(&mut self) {
        self.stop();
    }
}
