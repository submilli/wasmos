//! The console's streams on their own: bounds, both ends closing, and the charge
//! (`docs/arch-plan.md` M7-06).

#![allow(clippy::panic)]


use super::*;
use crate::budget::MemoryBudget;

fn block_on<F: std::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| panic!("runtime: {e}"))
        .block_on(f)
}

#[test]
fn output_holds_at_most_its_capacity_and_the_reader_frees_it() {
    let (out, mut reader) = console_output();
    let big = vec![7_u8; CONSOLE_STREAM_CAPACITY + 1000];
    assert_eq!(out.stream.push(&big), CONSOLE_STREAM_CAPACITY);
    assert_eq!(out.stream.room(), 0);
    assert_eq!(out.stream.push(b"x"), 0);
    assert_eq!(reader.try_recv().map(|b| b.len()), Some(CONSOLE_STREAM_CAPACITY));
    assert_eq!(reader.try_recv(), None);
    assert_eq!(out.stream.room(), CONSOLE_STREAM_CAPACITY);
    assert_eq!(reader.high_water(), CONSOLE_STREAM_CAPACITY);
}

#[test]
fn output_without_a_reader_is_dropped_and_never_full() {
    let (out, reader) = console_output();
    assert_eq!(out.stream.push(&[1; 1000]), 1000);
    drop(reader);
    assert!(out.stream.is_empty());
    assert_eq!(out.stream.room(), usize::MAX);
    let big = vec![0_u8; CONSOLE_STREAM_CAPACITY * 4];
    assert_eq!(out.stream.push(&big), big.len());
    assert!(out.stream.is_empty());
}

#[test]
fn reader_gets_what_is_left_and_then_the_end() {
    let (out, reader) = console_output();
    assert_eq!(out.stream.push(b"last words"), 10);
    drop(out);
    assert_eq!(block_on(reader.read_to_end()), b"last words");
}

#[test]
fn reader_waits_for_bytes() {
    let (out, mut reader) = console_output();
    let got = block_on(async move {
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            out.stream.push(b"later");
            out
        });
        let first = reader.recv().await;
        drop(writer.await);
        (first, reader.recv().await)
    });
    assert_eq!(got, (Some(b"later".to_vec()), None));
}

#[test]
fn input_holds_at_most_its_capacity_and_the_writer_waits_for_room() {
    let (writer, input) = console_input();
    let big = vec![3_u8; CONSOLE_STREAM_CAPACITY * 3];
    let budget = MemoryBudget::new(64 << 20);
    let mut console = ConsoleState::new(
        &budget,
        ConsoleStreams { input: Some(input), ..ConsoleStreams::default() },
        &crate::event::NetWakeQueue::new(),
        None,
    )
    .unwrap_or_else(|e| panic!("console: {e:?}"));
    let total = block_on(async {
        let sent = async {
            let r = writer.write_all(&big).await;
            writer.close();
            r
        };
        let read = async {
            let mut total = 0_usize;
            loop {
                match console.read_stdin(4096) {
                    Some(b) if b.is_empty() => return total,
                    Some(b) => total = total.saturating_add(b.len()),
                    None => tokio::task::yield_now().await,
                }
            }
        };
        let (sent, total) = tokio::join!(sent, read);
        assert_eq!(sent, Ok(()));
        total
    });
    assert_eq!(total, big.len());
    assert_eq!(writer.high_water(), CONSOLE_STREAM_CAPACITY);
}

#[test]
fn writer_fails_once_the_os_has_ended() {
    let (writer, input) = console_input();
    assert_eq!(writer.try_write(b"before"), Ok(6));
    drop(input);
    assert_eq!(writer.try_write(b"after"), Err(ConsoleClosed));
    assert_eq!(block_on(writer.write_all(b"after")), Err(ConsoleClosed));
}

#[test]
fn stdin_is_the_initial_bytes_then_the_stream_then_end_of_file() {
    let (writer, input) = console_input();
    let budget = MemoryBudget::new(64 << 20);
    let mut console = ConsoleState::new(
        &budget,
        ConsoleStreams {
            stdin: b"first ".to_vec(),
            input: Some(input),
            ..ConsoleStreams::default()
        },
        &crate::event::NetWakeQueue::new(),
        None,
    )
    .unwrap_or_else(|e| panic!("console: {e:?}"));
    assert_eq!(console.read_stdin(100), Some(b"first ".to_vec()));
    assert_eq!(console.read_stdin(100), None, "an empty stream with a writer waits");
    assert_eq!(console.stdin_events() & POLLIN, 0);
    assert_eq!(writer.try_write(b"then"), Ok(4));
    assert_eq!(console.stdin_readable(), 4);
    assert_eq!(console.read_stdin(100), Some(b"then".to_vec()));
    assert!(console.keeps_alive(), "a writer may still send input");
    drop(writer);
    assert!(!console.keeps_alive());
    assert_eq!(console.read_stdin(100), Some(Vec::new()));
    assert_eq!(console.stdin_events() & (POLLIN | POLLHUP), POLLIN | POLLHUP);
}

#[test]
fn streams_are_charged_while_the_os_runs() {
    let budget = MemoryBudget::new(64 << 20);
    let (_w, input) = console_input();
    let (out, _r1) = console_output();
    let (err, _r2) = console_output();
    let mut console = ConsoleState::new(
        &budget,
        ConsoleStreams { stdin: Vec::new(), input: Some(input), stdout: Some(out), stderr: Some(err) },
        &crate::event::NetWakeQueue::new(),
        None,
    )
    .unwrap_or_else(|e| panic!("console: {e:?}"));
    let three = u64::try_from(3 * CONSOLE_STREAM_CAPACITY).unwrap_or(0);
    assert_eq!(budget.used(), three);
    console.close();
    assert_eq!(budget.used(), 0);

    let small = MemoryBudget::new(three - 1);
    let (out, _r) = console_output();
    let (err, _r) = console_output();
    let (_w, input) = console_input();
    let refused = ConsoleState::new(
        &small,
        ConsoleStreams { stdin: Vec::new(), input: Some(input), stdout: Some(out), stderr: Some(err) },
        &crate::event::NetWakeQueue::new(),
        None,
    );
    assert!(refused.is_err());
    assert_eq!(small.used(), 0);
}

#[test]
fn a_full_output_with_a_reader_keeps_the_os_alive() {
    let budget = MemoryBudget::new(64 << 20);
    let (out, mut reader) = console_output();
    let mut console = ConsoleState::new(
        &budget,
        ConsoleStreams { stdout: Some(out), ..ConsoleStreams::default() },
        &crate::event::NetWakeQueue::new(),
        None,
    )
    .unwrap_or_else(|e| panic!("console: {e:?}"));
    assert!(!console.keeps_alive());
    assert_eq!(console.push_output(false, b"waiting"), Ok(7));
    assert!(console.keeps_alive());
    assert_eq!(reader.try_recv(), Some(b"waiting".to_vec()));
    assert!(!console.keeps_alive());
    assert_eq!(console.captured_stdout(), b"");
    assert_eq!(console.push_output(true, b"kept"), Ok(4));
    assert_eq!(console.captured_stderr(), b"kept");
}
