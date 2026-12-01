use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) struct LimitedBody(pub Vec<u8>);
pub(crate) const LIMIT: usize = 64 * 1024 * 1024;
impl AsyncWrite for LimitedBody {
    fn poll_write(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.0.len().saturating_add(bytes.len()) > LIMIT {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "SigV4 body exceeds buffer limit",
            )));
        }
        self.0.extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
pub(crate) async fn emit<W: AsyncWrite + Unpin>(
    write: &mut W,
    bytes: &[u8],
    chunked: bool,
) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if chunked {
        write
            .write_all(format!("{:x}\r\n", bytes.len()).as_bytes())
            .await?;
    }
    write.write_all(bytes).await?;
    if chunked {
        write.write_all(b"\r\n").await?;
    }
    Ok(())
}
pub(crate) async fn transform<R: tokio::io::AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    read: &mut R,
    write: &mut W,
    pairs: &[(&[u8], &[u8])],
    chunked: bool,
) -> io::Result<()> {
    let keep = pairs.iter().map(|(s, _)| s.len()).max().unwrap_or(1) - 1;
    let mut pending = Vec::new();
    let mut buffer = [0; 16384];
    loop {
        let n = read.read(&mut buffer).await?;
        pending.extend_from_slice(&buffer[..n]);
        let limit = if n == 0 {
            pending.len()
        } else {
            pending.len().saturating_sub(keep)
        };
        let mut i = 0;
        let mut out = Vec::new();
        while i < limit {
            if let Some((fake, real)) = pairs
                .iter()
                .find(|(fake, _)| pending[i..].starts_with(fake))
            {
                out.extend_from_slice(real);
                i += fake.len();
            } else {
                out.push(pending[i]);
                i += 1;
            }
        }
        emit(write, &out, chunked).await?;
        pending.drain(..i);
        if n == 0 {
            break;
        }
    }
    if chunked {
        write.write_all(b"0\r\n\r\n").await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn streaming_split_at_every_offset() {
        let fake = b"fake_value_fixture";
        for split in 1..fake.len() {
            let (mut writer, mut reader) = tokio::io::duplex(1);
            let mut result = Vec::new();
            let feed = async {
                writer.write_all(&fake[..split]).await.unwrap();
                writer.write_all(&fake[split..]).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let pairs: &[(&[u8], &[u8])] = &[(fake, b"fixture")];
            let ((), changed) =
                tokio::join!(feed, transform(&mut reader, &mut result, pairs, false));
            changed.unwrap();
            assert_eq!(result, b"fixture");
        }
    }
}
