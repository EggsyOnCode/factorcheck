fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(factorcheck_mock_cxml_network::run(&args));
}
