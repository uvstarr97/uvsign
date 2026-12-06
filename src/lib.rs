//! uvsign: a stdio MCP server that passes uvmcp's tools through and signs only what it has checked.

pub mod abi;
pub mod chains;
pub mod cli;
pub mod config;
pub mod confirm;
pub mod keys;
pub mod limits;
pub mod mcp;
pub mod ops;
pub mod price;
pub mod route;
pub mod rpc;
pub mod seal;
pub mod settings;
pub mod setup;
pub mod ui;
pub mod update;
pub mod verify;
#[cfg(windows)]
pub mod win;
