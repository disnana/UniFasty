use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep, sleep_until};

use crate::policy::{HEAD_LIMIT, validate_response};

pub type Progress = Arc<Mutex<Instant>>;

#[derive(Default)]
pub struct Head {
    bytes: Vec<u8>,
    used: usize,
}

impl Head {
    fn buffer(&mut self) -> &mut [u8] {
        if self.bytes.is_empty() {
            self.bytes.resize(HEAD_LIMIT, 0);
        }
        &mut self.bytes[self.used..]
    }

    fn advance(&mut self, read: usize) -> Option<usize> {
        let search_from = self.used.saturating_sub(3);
        self.used += read;
        self.bytes[search_from..self.used]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| search_from + index + 4)
    }

    fn finish(mut self) -> Bytes {
        self.bytes.truncate(self.used);
        self.bytes.into()
    }
}

pub enum ReadHeadError {
    Empty,
    Invalid,
    Oversize,
}

pub async fn request_head(
    socket: &mut (impl AsyncRead + Unpin),
) -> Result<(Bytes, usize), ReadHeadError> {
    let mut head = Head::default();
    loop {
        if head.used == HEAD_LIMIT {
            return Err(ReadHeadError::Oversize);
        }
        let read = socket
            .read(head.buffer())
            .await
            .map_err(|_| ReadHeadError::Invalid)?;
        if read == 0 {
            return Err(if head.used == 0 {
                ReadHeadError::Empty
            } else {
                ReadHeadError::Invalid
            });
        }
        if let Some(end) = head.advance(read) {
            return Ok((head.finish(), end));
        }
    }
}

pub struct Transport<I> {
    inner: I,
    prefix: Bytes,
    response_head: Option<Head>,
    write_timeout: Duration,
    write_timer: Option<Pin<Box<Sleep>>>,
    progress: Option<Progress>,
}

impl<I> Transport<I> {
    pub fn new(inner: I, write_timeout: Duration) -> Self {
        Self {
            inner,
            prefix: Bytes::new(),
            response_head: None,
            write_timeout,
            write_timer: None,
            progress: None,
        }
    }

    pub fn replay(mut self, prefix: Bytes) -> Self {
        self.prefix = prefix;
        self
    }

    pub fn inspect_response(mut self) -> Self {
        self.response_head = Some(Head::default());
        self
    }

    pub fn watch_progress(mut self, progress: Progress) -> Self {
        self.progress = Some(progress);
        self
    }

    fn write_deadline<T>(
        &mut self,
        result: Poll<io::Result<T>>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.write_timer = None;
            return result;
        }
        let timer = self
            .write_timer
            .get_or_insert_with(|| Box::pin(sleep(self.write_timeout)));
        if timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Poll::Pending
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for Transport<I> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        destination: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if destination.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        while let Some(head) = &mut this.response_head {
            if head.used == HEAD_LIMIT {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            let mut target = ReadBuf::new(head.buffer());
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut target))?;
            let read = target.filled().len();
            if read == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            if let Some(end) = head.advance(read) {
                if validate_response(&head.bytes[..end]).is_err() {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                this.prefix = this.response_head.take().unwrap().finish();
            }
        }
        if !this.prefix.is_empty() {
            let size = this.prefix.len().min(destination.remaining());
            destination.put_slice(&this.prefix[..size]);
            this.prefix.advance(size);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, destination)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for Transport<I> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, data);
        if let Poll::Ready(Ok(written)) = result
            && written > 0
            && let Some(progress) = &this.progress
        {
            *progress.lock().unwrap() = Instant::now();
        }
        this.write_deadline(result, cx)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        this.write_deadline(result, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_shutdown(cx);
        this.write_deadline(result, cx)
    }
}

pub async fn idle_tunnel(progress: Progress, limit: Duration) {
    loop {
        let deadline = *progress.lock().unwrap() + limit;
        if deadline <= Instant::now() {
            return;
        }
        sleep_until(deadline).await;
    }
}
