//! QA tests of every CLI command: happy paths, bad arguments, exit codes and secret handling.

mod common;

mod qa_cli {
    mod access;
    mod arguments;
    mod documents;
    mod global;
    mod harness;
    #[cfg(unix)]
    mod key_command;
    mod key_file;
    mod members;
    mod messages;
    mod queries;
    mod records;
    mod restore;
    mod robustness;
    mod witness_first_use;
    mod workers;
    mod workers_keys;
}
