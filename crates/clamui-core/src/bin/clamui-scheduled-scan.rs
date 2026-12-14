fn main() {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    std::process::exit(clamui_core::cli::run_text_args(
        &args,
        clamui_core::scheduler::run_scheduled,
    ));
}
