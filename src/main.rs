use rustcask::{Config, Db, SyncStrategy};
use std::{env, path::PathBuf};

fn main() -> std::io::Result<()> {
    let mut args = env::args().skip(1).collect::<Vec<_>>();
    if args.len() < 2 {
        eprintln!("Usage:");
        eprintln!("  rustcask <data_dir> put <key> <value>");
        eprintln!("  rustcask <data_dir> get <key>");
        eprintln!("  rustcask <data_dir> del <key>");
        eprintln!("  rustcask <data_dir> merge");
        eprintln!("  rustcask <data_dir> sync");
        std::process::exit(1);
    }

    let dir = PathBuf::from(&args[0]);
    let cmd = args[1].as_str();

    let mut cfg = Config::new(&dir);
    cfg.sync = SyncStrategy::None;
    let mut db = Db::open(cfg)?;

    match cmd {
        "put" => {
            if args.len() != 4 {
                eprintln!("put requires <key> <value>");
                std::process::exit(1);
            }
            let key = args[2].as_bytes();
            let val = args[3].as_bytes();
            db.put(key, val)?;
            println!("OK");
        }
        "get" => {
            if args.len() != 3 {
                eprintln!("get requires <key>");
                std::process::exit(1);
            }
            let key = args[2].as_bytes();
            match db.get(key)? {
                Some(v) => println!("{}", String::from_utf8_lossy(&v)),
                None => println!("<nil>"),
            }
        }
        "del" => {
            if args.len() != 3 {
                eprintln!("del requires <key>");
                std::process::exit(1);
            }
            db.delete(args[2].as_bytes())?;
            println!("OK");
        }
        "merge" => {
            db.merge()?;
            println!("OK");
        }
        "sync" => {
            db.sync()?;
            println!("OK");
        }
        _ => {
            eprintln!("unknown command");
            std::process::exit(1);
        }
    }

    Ok(())
}
