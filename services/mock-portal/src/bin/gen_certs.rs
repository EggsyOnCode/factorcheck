fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(factorcheck_mock_portal::certs::run_gen_certs(&args));
}
