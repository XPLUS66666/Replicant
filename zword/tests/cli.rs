use std::process::Command;

#[test]
fn command_help_runs_through_executable_entry_point() {
    let help = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("--help")
        .output()
        .expect("running zword --help");
    assert!(
        help.status.success(),
        "{}",
        String::from_utf8_lossy(&help.stderr)
    );
    let stdout = String::from_utf8_lossy(&help.stdout);
    for command in [
        "apfs-file-extents",
        "cil-instructions",
        "cil-decompile",
        "cil-read-decompilation",
        "cil-sweep-prepare",
        "cil-sweep-page",
        "dex-decompile",
        "dex-read-decompilation",
        "dex-sweep-prepare",
        "dex-sweep-page",
        "jvm-decompile",
        "jvm-read-decompilation",
        "jvm-sweep-prepare",
        "jvm-sweep-classes",
        "sweep-export",
        "strings-build",
        "strings-xrefs",
        "functions",
        "symbols",
        "catalog",
        "decompile-at",
    ] {
        assert!(stdout.contains(command));
    }
}
