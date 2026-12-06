//! Контракт сетевого backend. Внутренние метаданные платформы остаются в адаптере.
#![forbid(unsafe_code)]

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Observe,
    Passthrough,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Received {
    Packet(usize),
    Timeout,
    End,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendError(pub String);

impl fmt::Display for BackendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BackendError {}

pub trait PacketBackend {
    /// Буфер принадлежит движку; backend обязан вернуть фактическую длину.
    fn receive(&mut self, buffer: &mut [u8]) -> Result<Received, BackendError>;
    /// В режиме passthrough отправляет только последний полученный пакет.
    fn forward(&mut self, packet: &[u8]) -> Result<(), BackendError>;
    /// Прекращает приём новых пакетов. Повторный вызов допустим.
    fn stop_receiving(&mut self) -> Result<(), BackendError>;
}
