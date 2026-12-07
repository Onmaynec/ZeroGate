//! ZGS v1: декларативные локальные стратегии, без исполнения произвольного кода.
#![forbid(unsafe_code)]
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{io::Read, path::Path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Stable,
    Experimental,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Direct {},
    TcpSplit { offset: u16 },
    TcpChunk { max_payload: u16 },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Strategy {
    pub schema_version: u32,
    pub id: String,
    pub version: String,
    pub min_engine: String,
    pub channel: Channel,
    pub protocols: Vec<Protocol>,
    pub operations: Vec<Operation>,
}

impl Strategy {
    pub fn load(path: &Path) -> Result<Self, String> {
        let file = std::fs::File::open(path).map_err(|e| format!("ZGS: {e}"))?;
        let mut bytes = Vec::new();
        file.take(65_537)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("ZGS: {e}"))?;
        if bytes.len() > 65_536 {
            return Err("ZGS больше 64 КиБ".into());
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| "ZGS должен быть UTF-8")?;
        Self::parse(text)
    }
    pub fn parse(text: &str) -> Result<Self, String> {
        if text.len() > 65_536 {
            return Err("ZGS больше 64 КиБ".into());
        }
        let s: Self = toml::from_str(text).map_err(|e| format!("Ошибка ZGS: {e}"))?;
        s.validate()?;
        Ok(s)
    }
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err("Неподдерживаемая версия ZGS".into());
        }
        if self.id.is_empty()
            || self.id.len() > 96
            || !self.id.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
            || !self.id.as_bytes()[0].is_ascii_alphanumeric()
            || !self.id.as_bytes()[self.id.len() - 1].is_ascii_alphanumeric()
        {
            return Err("Недопустимый идентификатор ZGS".into());
        }
        Version::parse(&self.version).map_err(|e| format!("Версия ZGS: {e}"))?;
        Version::parse(&self.min_engine).map_err(|e| format!("Минимальная версия ядра: {e}"))?;
        if self.protocols.is_empty()
            || self.protocols.len() > 2
            || self
                .protocols
                .iter()
                .enumerate()
                .any(|(i, p)| self.protocols[..i].contains(p))
        {
            return Err("ZGS: нужно указать уникальные tcp и/или udp".into());
        }
        match self.operations.as_slice() {
            [Operation::Direct {}] => {}
            [Operation::TcpSplit { offset }]
                if (1..=1460).contains(offset)
                    && self.channel == Channel::Experimental
                    && self.protocols == [Protocol::Tcp] => {}
            [Operation::TcpSplit { .. }] => {
                return Err("tcp_split: experimental, только tcp, offset 1–1460".into())
            }
            [Operation::TcpChunk { max_payload }]
                if (1..=1460).contains(max_payload)
                    && self.channel == Channel::Experimental
                    && self.protocols == [Protocol::Tcp] => {}
            [Operation::TcpChunk { .. }] => {
                return Err("tcp_chunk: experimental, только tcp, max_payload 1–1460".into())
            }
            _ => return Err("ZGS v1: требуется ровно одна операция".into()),
        }
        Ok(())
    }
    pub fn check_engine(&self, engine: &str) -> Result<(), String> {
        self.validate()?;
        let current = Version::parse(engine).map_err(|e| e.to_string())?;
        let min = Version::parse(&self.min_engine).map_err(|e| e.to_string())?;
        if current.cmp_precedence(&min).is_lt() {
            return Err(format!("Для ZGS требуется ядро версии {min} или новее"));
        }
        Ok(())
    }
    pub fn live_allowed(&self) -> bool {
        self.channel == Channel::Stable && self.operations == [Operation::Direct {}]
    }
    pub fn operation_name(&self) -> &'static str {
        match self.operations.as_slice() {
            [Operation::Direct {}] => "direct",
            [Operation::TcpSplit { .. }] => "tcp_split",
            [Operation::TcpChunk { .. }] => "tcp_chunk",
            _ => "invalid",
        }
    }
    pub fn check_scope(
        &self,
        protocols: impl IntoIterator<Item = Protocol>,
        live: bool,
    ) -> Result<(), String> {
        self.validate()?;
        if live && !self.live_allowed() {
            return Err("Экспериментальная ZGS не допускается к живому запуску".into());
        }
        if protocols.into_iter().any(|p| !self.protocols.contains(&p)) {
            return Err("ZGS не поддерживает все транспорты сетевого профиля".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE:&str = "schema_version=1\nid='baseline.direct'\nversion='1.0.0'\nmin_engine='0.1.0-alpha.2'\nchannel='stable'\nprotocols=['tcp','udp']\n[[operations]]\nkind='direct'\n";
    #[test]
    fn valid_baseline() {
        let s = Strategy::parse(BASE).unwrap();
        assert!(s.check_engine("0.1.0-alpha.2").is_ok());
        assert!(s.check_engine("0.1.0-alpha.1").is_err());
    }
    #[test]
    fn min_engine_ignores_build_metadata() {
        let s = Strategy::parse(&BASE.replace("0.1.0-alpha.2", "0.1.0-alpha.2+build.9")).unwrap();
        assert!(s.check_engine("0.1.0-alpha.2").is_ok());
    }
    #[test]
    fn rejects_unknown() {
        assert!(Strategy::parse(&BASE.replace("direct'\n", "mutate'\n")).is_err());
        assert!(Strategy::parse(&format!("{BASE}extra=true")).is_err());
    }
    #[test]
    fn rejects_duplicates() {
        assert!(Strategy::parse(&BASE.replace("'tcp','udp'", "'tcp','tcp'")).is_err());
    }
    #[test]
    fn scope_compatibility() {
        let s = Strategy::parse(&BASE.replace("'tcp','udp'", "'tcp'")).unwrap();
        assert!(s.check_scope([Protocol::Udp], true).is_err());
        assert!(s.check_scope([Protocol::Tcp], true).is_ok());
    }
    #[test]
    fn experiment_plan_only() {
        let s = Strategy::parse(&BASE.replace("'stable'", "'experimental'")).unwrap();
        assert!(s.check_scope([Protocol::Tcp], false).is_ok());
        assert!(s.check_scope([Protocol::Tcp], true).is_err());
    }
    #[test]
    fn split_experiment_only() {
        let t = BASE
            .replace("'stable'", "'experimental'")
            .replace("'tcp','udp'", "'tcp'")
            .replace("kind='direct'", "kind='tcp_split'\noffset=8");
        let s = Strategy::parse(&t).unwrap();
        assert_eq!(s.operation_name(), "tcp_split");
        assert!(!s.live_allowed());
        assert!(s.check_scope([Protocol::Tcp], false).is_ok());
        assert!(s.check_scope([Protocol::Tcp], true).is_err());
        assert!(Strategy::parse(&t.replace("'experimental'", "'stable'")).is_err());
        assert!(Strategy::parse(&t.replace("offset=8", "offset=0")).is_err());
        assert!(Strategy::parse(&t.replace("'tcp'", "'udp'")).is_err());
    }
    #[test]
    fn chunk_validation() {
        let t = BASE
            .replace("'stable'", "'experimental'")
            .replace("'tcp','udp'", "'tcp'")
            .replace("kind='direct'", "kind='tcp_chunk'\nmax_payload=16");
        let s = Strategy::parse(&t).unwrap();
        assert_eq!(s.operation_name(), "tcp_chunk");
        assert!(!s.live_allowed());
        assert!(s.check_scope([Protocol::Tcp], true).is_err());
        assert!(Strategy::parse(&t.replace("max_payload=16", "max_payload=1461")).is_err());
        assert!(Strategy::parse(&t.replace("max_payload=16", "max_payload=0")).is_err());
        assert!(Strategy::parse(&t.replace("'experimental'", "'stable'")).is_err());
    }
    #[test]
    fn rejects_size() {
        assert!(Strategy::parse(&" ".repeat(65_537)).is_err());
    }
}
