use ai_monitor_agent::*;
use std::path::Path;
fn main() -> anyhow::Result<()> {
    let c = Config::load(Path::new("configs/agent.toml"))?;
    let mut l = linux::Linux::default();
    println!("{}", serde_json::to_string(&l.collect(&c, 0))?);
    Ok(())
}
