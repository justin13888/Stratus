//! Generates the client from the checked-in OpenAPI document.

fn main() {
    let out_dir = std::env::var("OUT_DIR").expect("cargo sets OUT_DIR for a build script");
    let build = spargen::Spec::new("../openapi.json").build(format!("{out_dir}/api.rs"));
    // `Required`: a build that could not register the document as a rebuild
    // trigger would ship a client that no longer matches it.
    spargen::generate(&build.with_cargo(spargen::CargoIntegration::Required)).expect_success();
}
