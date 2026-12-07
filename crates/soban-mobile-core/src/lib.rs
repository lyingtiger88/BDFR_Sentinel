use anyhow::Result;
use sentinel_core::{EngineRegistry, FileScanner, ScanReport, ScannerConfig};
use sentinel_definitions::{ClamHashDatabase, HashDefinitionEngine};
use sentinel_pe::PeAnalyzerEngine;
pub struct MobileScanner {
    scanner: FileScanner,
}
impl MobileScanner {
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
        anyhow::ensure!(hashes.has_definitions(), "No malware definitions installed");
        registry.register(hashes);
        Ok(Self {
            scanner: FileScanner::new(config, registry),
        })
    }
    pub fn scan(&self, label: &str, bytes: &[u8]) -> Result<ScanReport> {
        Ok(self.scanner.scan_buffer(label, bytes)?)
    }
}
#[cfg(target_os = "android")]
#[no_mangle]
pub extern "system" fn Java_com_soban_mobile_NativeScanner_scan(
    mut env: jni::JNIEnv,
    _class: jni::objects::JClass,
    label: jni::objects::JString,
    data: jni::objects::JByteArray,
    hdb: jni::objects::JString,
    hsb: jni::objects::JString,
) -> jni::sys::jstring {
    let result = (|| -> Result<String> {
        let label: String = env.get_string(&label)?.into();
        let hdb: String = env.get_string(&hdb)?.into();
        let hsb: String = env.get_string(&hsb)?.into();
        let bytes = env.convert_byte_array(data)?;
        let scanner = MobileScanner::new(
            if hdb.is_empty() { None } else { Some(&hdb) },
            if hsb.is_empty() { None } else { Some(&hsb) },
            ScannerConfig::default(),
        )?;
        Ok(serde_json::to_string(&scanner.scan(&label, &bytes)?)?)
    })();
    let output = match result {
        Ok(v) => v,
        Err(e) => format!(
            r#"{{"error":{}}}"#,
            serde_json::to_string(&e.to_string()).unwrap_or_else(|_| "\"scan failed\"".into())
        ),
    };
    env.new_string(output)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}
