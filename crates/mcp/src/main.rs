//! `please-mcp`: serve the PLEASE pipeline to agents over MCP stdio.

use please_mcp::PleaseMcp;
use rmcp::{transport::stdio, ServiceExt};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let service = PleaseMcp::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
