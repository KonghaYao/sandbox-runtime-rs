use crate::{PolicyState, policy::DialError};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
};

async fn bytes(socket: &mut UnixStream, length: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; length];
    socket.read_exact(&mut bytes).await?;
    Ok(bytes)
}
async fn reply(socket: &mut UnixStream, code: u8) -> io::Result<()> {
    socket.write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0]).await
}
fn ssh_disconnect(description: &str) -> Vec<u8> {
    let text = srt_core::attribution::cut_utf16(
        &srt_core::attribution::sanitize_violation_text(description),
        1000,
    );
    let mut payload = vec![1];
    payload.extend_from_slice(&1_u32.to_be_bytes());
    payload.extend_from_slice(&(text.len() as u32).to_be_bytes());
    payload.extend_from_slice(text.as_bytes());
    payload.extend_from_slice(&0_u32.to_be_bytes());
    let mut padding = 8 - ((5 + payload.len()) % 8);
    if padding < 4 {
        padding += 8;
    }
    let mut packet = ((1 + payload.len() + padding) as u32)
        .to_be_bytes()
        .to_vec();
    packet.push(padding as u8);
    packet.extend(payload);
    packet.resize(packet.len() + padding, 0);
    packet
}

pub async fn serve(socket: UnixStream, state: Arc<PolicyState>, token: &str) -> io::Result<()> {
    crate::policy::COMMAND
        .scope(
            std::cell::RefCell::new(None),
            serve_inner(socket, state, token),
        )
        .await
}
async fn serve_inner(
    mut socket: UnixStream,
    state: Arc<PolicyState>,
    token: &str,
) -> io::Result<()> {
    let greeting = bytes(&mut socket, 2).await?;
    // SOCKS4 没有会话认证载体，保持 fail-closed。
    if greeting[0] != 5 {
        return Ok(());
    }
    let methods = bytes(&mut socket, usize::from(greeting[1])).await?;
    let authenticated = if methods.contains(&2) {
        socket.write_all(&[5, 2]).await?;
        let user = bytes(&mut socket, 2).await?;
        if user[0] != 1 {
            return Ok(());
        }
        let user = bytes(&mut socket, usize::from(user[1])).await?;
        let n = socket.read_u8().await?;
        let password = bytes(&mut socket, usize::from(n)).await?;
        let valid = (user == b"srt" || user.starts_with(b"srt.")) && password == token.as_bytes();
        socket.write_all(&[1, if valid { 0 } else { 1 }]).await?;
        if !valid {
            return Ok(());
        }
        crate::policy::COMMAND.with(|c| {
            *c.borrow_mut() = crate::policy::command_user(&String::from_utf8_lossy(&user))
        });
        true
    } else {
        // 与 TS 一致：仅完成 no-auth 握手以报告拒绝，绝不匿名拨号。
        socket.write_all(&[5, 0]).await?;
        false
    };
    let header = bytes(&mut socket, 4).await?;
    if header[0] != 5 || header[2] != 0 {
        return Ok(());
    }
    if header[1] != 1 {
        return reply(&mut socket, 7).await;
    }
    let host = match header[3] {
        1 => {
            let b = bytes(&mut socket, 4).await?;
            Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string()
        }
        3 => {
            let n = socket.read_u8().await?;
            String::from_utf8_lossy(&bytes(&mut socket, usize::from(n)).await?).into_owned()
        }
        4 => {
            let b = bytes(&mut socket, 16).await?;
            let mut ip = [0; 16];
            ip.copy_from_slice(&b);
            Ipv6Addr::from(ip).to_string()
        }
        _ => return reply(&mut socket, 8).await,
    };
    let port = socket.read_u16().await?;
    if !authenticated {
        if crate::canonical_host(&host).is_none() {
            return reply(&mut socket, 2).await;
        }
        let reason = state.probe_denied(&host, port);
        if port != 22 {
            return reply(&mut socket, 2).await;
        }
        let description = reason.as_deref().unwrap_or("This proxy requires authentication, and this client did not offer an authentication method, so the connection was refused.");
        reply(&mut socket, 0).await?;
        socket.write_all(b"SSH-2.0-policy_refusal\r\n").await?;
        return socket.write_all(&ssh_disconnect(description)).await;
    }
    if state.flag("refuseOpaqueTunnels") {
        state.record(format!(
            "deny socks-tunnel {host}:{port} (refuseOpaqueTunnels)"
        ));
        return reply(&mut socket, 1).await;
    }
    let host = match state.check(&host, port) {
        Ok(host) => host,
        Err(_) => return reply(&mut socket, 2).await,
    };
    match state.dial(&host, port).await {
        Ok(mut upstream) => {
            reply(&mut socket, 0).await?;
            tokio::io::copy_bidirectional(&mut socket, &mut upstream).await?;
            Ok(())
        }
        Err(DialError::Denied(_)) => reply(&mut socket, 2).await,
        Err(DialError::Io(_)) => reply(&mut socket, 4).await,
    }
}
