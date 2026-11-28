//! e9: unbounded recursion that alternates Wasm -> host import -> Wasm through the patched
//! `Func::call_on_fiber`. A sandbox must end this with a clean trap. Run in a child process.

use futures::executor::block_on;
use wasmtime::*;

struct Hop {
    f: Option<Func>,
    depth: u64,
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or("").to_string()
}

pub fn child(cfg: Config, wasm_frames_between_hops: i32) -> Result<()> {
    let engine = Engine::new(&cfg)?;
    let wat = format!(
        r#"(module
      (import "env" "hop" (func $hop (param i64)))
      (func $inner (param $n i64) (param $k i32)
        (if (i32.eqz (local.get $k))
          (then (call $hop (local.get $n)))
          (else (call $inner (local.get $n) (i32.sub (local.get $k) (i32.const 1))))))
      (func (export "f") (param $n i64) (call $inner (local.get $n) (i32.const {wasm_frames_between_hops}))))"#
    );
    let module = Module::new(&engine, wat)?;
    let mut linker: Linker<Hop> = Linker::new(&engine);
    linker.func_new("env", "hop", FuncType::new(&engine, [ValType::I64], []), |mut c, a, _r| {
        let n = a[0].unwrap_i64();
        c.data_mut().depth = n as u64;
        let Some(f) = c.data().f else { bail!("f not set") };
        f.call_on_fiber(&mut c, &[Val::I64(n + 1)], &mut [])
    })?;
    let mut store = Store::new(&engine, Hop { f: None, depth: 0 });
    store.set_epoch_deadline(u64::MAX / 2);
    let inst = block_on(linker.instantiate_async(&mut store, &module))?;
    let f = inst.get_func(&mut store, "f").ok_or_else(|| format_err!("no f"))?;
    store.data_mut().f = Some(f);
    let entry = inst.get_typed_func::<i64, ()>(&mut store, "f")?;
    let fid = store.spawn_task_fiber(entry, 0)?;
    use std::io::Write;
    println!("e9[k={wasm_frames_between_hops}] starting unbounded wasm<->host recursion");
    std::io::stdout().flush().ok();
    let r = block_on(store.step_task_fiber(fid));
    println!(
        "e9[k={wasm_frames_between_hops}] step -> {} at hop depth {}",
        match &r {
            Ok(s) => format!("Ok({s:?})"),
            Err(e) => format!("Err({})", first_line(&format!("{e:#}"))),
        },
        store.data().depth
    );
    Ok(())
}

pub fn parent() -> Result<()> {
    let exe = std::env::current_exe()?;
    for k in ["0", "64"] {
        let out = std::process::Command::new(&exe).args(["e9", k]).output()?;
        print!("{}", String::from_utf8_lossy(&out.stdout));
        let err = String::from_utf8_lossy(&out.stderr);
        if !err.trim().is_empty() {
            println!("e9[k={k}] stderr: {}", err.trim().lines().take(3).collect::<Vec<_>>().join(" | "));
        }
        use std::os::unix::process::ExitStatusExt;
        println!("e9[k={k}] child exit: code={:?} signal={:?}\n", out.status.code(), out.status.signal());
    }
    Ok(())
}
