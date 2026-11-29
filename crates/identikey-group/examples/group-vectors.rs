//! Write the §17 vector files of `identikey-group-v1` from fixed seeds.
//!
//! ```text
//! cargo run -p identikey-group --features scenarios --example group-vectors
//! ```
//!
//! Writes one file per slot to `docs/standards/vectors/group-v1/` at the
//! workspace root, and removes any other `.json` file there. Running it twice
//! gives the same bytes; `tests/vectors_disk.rs` checks that the published
//! files are what this writes.

use std::{fs, path::PathBuf};

use identikey_group::vectors;

fn main() -> std::io::Result<()> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/standards/vectors/group-v1");
    fs::create_dir_all(&dir)?;
    let files = vectors::files();
    let names: Vec<String> = files.iter().map(|f| vectors::file_name(f.slot)).collect();
    for entry in fs::read_dir(&dir)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
        if name.ends_with(".json") && !names.contains(&name) {
            fs::remove_file(&path)?;
        }
    }
    let mut cases = 0;
    for f in &files {
        fs::write(dir.join(vectors::file_name(f.slot)), vectors::render(f))?;
        cases += f.cases.len();
    }
    println!("wrote {} files, {} cases, to {}", files.len(), cases, dir.display());
    Ok(())
}
