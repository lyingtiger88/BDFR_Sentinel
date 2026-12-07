//! Shared on-demand scanner for user-authorized mobile content.
use anyhow::Result;
use sentinel_core::{EngineRegistry, FileScanner, ScanReport, ScannerConfig};
use sentinel_definitions::{ClamHashDatabase, HashDefinitionEngine};
use sentinel_pe::PeAnalyzerEngine;

pub struct MobileScanner {
    scanner: FileScanner,
}

impl MobileScanner {
    /// Call with verified signature databases. Missing databases are rejected.
    pub fn new(hdb: Option<&str>, hsb: Option<&str>, config: ScannerConfig) -> Result<Self> {
        let mut registry = EngineRegistry::new();
        registry.register(PeAnalyzerEngine);
        let mut hashes = HashDefinitionEngine::new();
        if let Some(text) = hdb {
            hashes = hashes.with_hdb(ClamHashDatabase::parse_hdb(text)?);
        }
        if let Some(text) = hsb {
            hashes = hashes.with_hsb(ClamHashDatabase::parse_hsb(text)?);
        }
        anyhow::ensure!(hashes.has_definitions(), "No hash definitions loaded");
        registry.register(hashes);
        Ok(Self {
            scanner: FileScanner::new(config, registry),
        })
    }

    pub fn scan(&self, label: &str, bytes: &[u8]) -> Result<ScanReport> {
        Ok(self.scanner.scan_buffer(label, bytes)?)
    }
}
