//! NetGate 命令行入口（带控制台）。
//!
//! 与 GUI 共用同一套库代码，只是保留 stdout 输出，方便脚本化与排查。

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        let help = vec!["--help".to_string()];
        std::process::exit(netgate::cli::run(&help));
    }
    std::process::exit(netgate::cli::run(&args));
}
