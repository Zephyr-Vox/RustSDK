//! Minimal headless host for manual CommunityServer Protocol v1 checks.

use std::{env, error::Error};

use zephyrvox_sdk::{Client, ClientConfig, ServerCard};

/// Probes the server and optionally opens an authenticated live control session.
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let card_value = env::var("ZEPHYRVOX_SERVER_CARD")?;
    let card = ServerCard::parse(&card_value)?;
    let device_id = env::var("ZEPHYRVOX_DEVICE_ID").unwrap_or_else(|_| "headless".to_owned());

    let (client, _events) = Client::new(
        ClientConfig::new(card)
            .with_device_id(device_id)
            .with_runtime(tokio::runtime::Handle::current()),
    )?;

    let metadata = client.probe().await?;
    println!(
        "protocol={} server={} activation_required={} codecs={} voice={}:{}",
        metadata.protocol_version,
        metadata.server.name,
        metadata.auth.activation_required,
        metadata.voice.codecs.len(),
        metadata.voice.endpoint.host,
        metadata.voice.endpoint.port
    );

    if let (Ok(username), Ok(password)) = (
        env::var("ZEPHYRVOX_USERNAME"),
        env::var("ZEPHYRVOX_PASSWORD"),
    ) {
        client.login_with_password(username, password).await?;
        client.connect().await?;
        client.wait_until_live().await?;
        println!(
            "control connection is live id={:?}",
            client.control_connection_id()
        );
    }

    client.shutdown().await?;
    Ok(())
}
