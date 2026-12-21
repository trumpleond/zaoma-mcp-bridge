#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod config;
mod frpc_mgr;
mod mcp_server;
mod oauth;
mod sandbox;
mod skills;
mod tools;
mod ui;

use std::net::TcpListener;

fn main() {
    let _instance_lock = match TcpListener::bind("127.0.0.1:48787") {
        Ok(l) => Some(l),
        Err(_) => {
            rfd::MessageDialog::new()
                .set_title("ZaoMa MCP Bridge")
                .set_description("程序已在后台运行，请查看右下角系统托盘图标。")
                .set_level(rfd::MessageLevel::Info)
                .show();
            return;
        }
    };

    let data_dir = config::resolve_data_dir();
    ui::run_app(data_dir);
}
