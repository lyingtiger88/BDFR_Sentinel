fn main() {
    println!("cargo:rerun-if-changed=../../assets/sentinel.ico");

    #[cfg(windows)]
    {
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            let mut resource = winresource::WindowsResource::new();
            resource
                .set_icon("../../assets/sentinel.ico")
                .set("ProductName", "Soban")
                .set("CompanyName", "BDFR")
                .set("FileDescription", "Soban Protection Service")
                .set("OriginalFilename", "bdfr-sentinel-service.exe")
                .set("LegalCopyright", "Copyright (c) BDFR");

            resource
                .compile()
                .expect("failed to compile Soban Windows resources");
        }
    }
}
