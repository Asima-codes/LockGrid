use LockGrid::config::Config;
use LockGrid::run;

/// Entry point for the LockGrid IAM platform.
#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    // Load configuration from environment variables
    let config = Config::from_env()?;

    // Start the server
    run(config).await
}
