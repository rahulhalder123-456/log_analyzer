use std::{
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};

pub fn read_log_file<P: AsRef<Path>>(path: P) -> std::io::Result<impl BufRead> {
    //Opaque return type
    let file = File::open(path)?;
    Ok(BufReader::new(file))
}
