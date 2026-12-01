use serde_json::json;
use srt_proxy::Proxy;
use std::io::{self, BufRead};

fn main() -> io::Result<()> {
    let path = std::env::args().nth(1).expect("配置路径");
    let config = serde_json::from_slice(&std::fs::read(path)?)?;
    let proxy = Proxy::start(config)?;
    let ca = proxy.ca().expect("TLS fixture 要求 CA");
    // fixture 的 token 通过私有管道交给客户端，不写入证据文件。
    println!(
        "{}",
        json!({"port":proxy.port,"token":proxy.token,"bundle":ca.trust_bundle_path,"cert":ca.cert_path,"key":ca.key_path})
    );
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    drop(proxy);
    Ok(())
}
