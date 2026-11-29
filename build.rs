fn main() {
    println!("cargo:rerun-if-changed=assets/logo.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/logo.ico")
            .set("ProductName", "VC - VPNClient")
            .set("FileDescription", "VC - VPNClient")
            .set("CompanyName", "Jordans Team")
            .set("LegalCopyright", "MIT License");
        if let Err(e) = res.compile() {
            panic!("Не удалось встроить иконку: {e}");
        }
    }
}
