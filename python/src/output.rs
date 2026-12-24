//! In-memory output adapter for the shared FlowTable, without CLI exporters.
use tokio::sync::mpsc::UnboundedSender;

pub(crate) struct ShardOutput<T>(UnboundedSender<T>);

impl<T> From<UnboundedSender<T>> for ShardOutput<T> {
    fn from(sender: UnboundedSender<T>) -> Self { Self(sender) }
}

impl<T> ShardOutput<T> {
    pub async fn export(&mut self, flow: T) {
        assert!(self.0.send(flow).is_ok(), "native flow receiver closed");
    }
    pub async fn flush(&mut self) {}
    pub async fn publish_watermark(&self, _: i64) {}
}
