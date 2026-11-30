(module
  (import "submilli" "memory" (memory i64 6))
  (import "linux" "SYS_fork" (func $sys_fork (result i64)))
  (import "linux" "SYS_wait4" (func $sys_wait4 (param i32 i64 i32 i64) (result i64)))
  (import "linux" "SYS_write" (func $sys_write (param i32 i64 i64) (result i64)))
  (import "linux" "SYS_exit_group" (func $sys_exit_group (param i32) (result i64)))
  (global $__stack_pointer (export "__stack_pointer") (mut i64) (i64.const 0x30000))
  (global $__tls_base (export "__tls_base") (mut i64) (i64.const 0x20000))

  ;; Linear memory layout (all inside the 6-page static image):
  ;;   0x10000..0x10100: result slots 0..31 (8 bytes each)
  ;;   0x10100..0x10200: scratch for atomic fixture
  ;;   0x103F0:          max_slot + 1 (i64)
  ;;   0x10400:          log count (i64)
  ;;   0x10408..0x10800: log entries (i64 each)
  ;;   0x10800:          wait4 wstatus scratch
  ;;   0x11000..0x12000: ASCII output buffer
  ;;   0x12000..0x12040: decimal digit scratch

  (func $fork (result i64)
    (local $pid i64)
    (local $st i32)
    (local.set $pid (call $sys_fork))
    (if (i64.lt_s (local.get $pid) (i64.const 0))
      (then (drop (call $sys_exit_group (i32.const 2)))))
    (if (i64.eqz (local.get $pid))
      (then (return (i64.const 0))))
    (drop (call $sys_wait4 (i32.wrap_i64 (local.get $pid)) (i64.const 0x10800) (i32.const 0) (i64.const 0)))
    (local.set $st (i32.load (i64.const 0x10800)))
    (if (i32.ne (local.get $st) (i32.const 0))
      (then (drop (call $sys_exit_group (i32.const 3)))))
    (i64.const 4242))

  (func $put (param $slot i64) (param $v i64)
    (local $n i64)
    (i64.store
      (i64.add (i64.const 0x10000) (i64.mul (local.get $slot) (i64.const 8)))
      (local.get $v))
    (local.set $n (i64.add (local.get $slot) (i64.const 1)))
    (if (i64.gt_u (local.get $n) (i64.load (i64.const 0x103F0)))
      (then (i64.store (i64.const 0x103F0) (local.get $n)))))

  (func $log (param $v i64)
    (local $cnt i64)
    (local.set $cnt (i64.load (i64.const 0x10400)))
    (i64.store
      (i64.add (i64.const 0x10408) (i64.mul (local.get $cnt) (i64.const 8)))
      (local.get $v))
    (i64.store (i64.const 0x10400) (i64.add (local.get $cnt) (i64.const 1))))

  (func $emit_byte (param $pos i64) (param $b i32) (result i64)
    (i32.store8 (i64.add (i64.const 0x11000) (local.get $pos)) (local.get $b))
    (i64.add (local.get $pos) (i64.const 1)))

  (func $emit_i64 (param $pos i64) (param $val i64) (result i64)
    (local $u i64)
    (local $n i64)
    (local $i i64)
    (if (i64.lt_s (local.get $val) (i64.const 0))
      (then
        (local.set $pos (call $emit_byte (local.get $pos) (i32.const 45))) ;; '-'
        (local.set $u (i64.sub (i64.const 0) (local.get $val))))
      (else
        (local.set $u (local.get $val))))
    (if (i64.eqz (local.get $u))
      (then
        (return (call $emit_byte (local.get $pos) (i32.const 48))))) ;; '0'
    (loop $digits
      (i32.store8
        (i64.add (i64.const 0x12000) (local.get $n))
        (i32.add (i32.const 48) (i32.wrap_i64 (i64.rem_u (local.get $u) (i64.const 10)))))
      (local.set $u (i64.div_u (local.get $u) (i64.const 10)))
      (local.set $n (i64.add (local.get $n) (i64.const 1)))
      (br_if $digits (i64.ne (local.get $u) (i64.const 0))))
    (local.set $i (local.get $n))
    (loop $rev
      (local.set $i (i64.sub (local.get $i) (i64.const 1)))
      (local.set $pos
        (call $emit_byte (local.get $pos)
          (i32.load8_u (i64.add (i64.const 0x12000) (local.get $i)))))
      (br_if $rev (i64.ne (local.get $i) (i64.const 0))))
    (local.get $pos))

  ;; Emit "log=a,b slots=x,y\n"
  (func $emit_summary
    (local $pos i64)
    (local $i i64)
    (local $cnt i64)
    ;; "log="
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 108)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 111)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 103)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 61)))
    (local.set $cnt (i64.load (i64.const 0x10400)))
    (local.set $i (i64.const 0))
    (block $log_done
      (loop $log_loop
        (br_if $log_done (i64.ge_u (local.get $i) (local.get $cnt)))
        (if (i64.ne (local.get $i) (i64.const 0))
          (then (local.set $pos (call $emit_byte (local.get $pos) (i32.const 44)))))
        (local.set $pos
          (call $emit_i64 (local.get $pos)
            (i64.load (i64.add (i64.const 0x10408) (i64.mul (local.get $i) (i64.const 8))))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $log_loop)))
    ;; " slots="
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 32)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 115)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 108)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 111)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 116)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 115)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 61)))
    (local.set $cnt (i64.load (i64.const 0x103F0)))
    (local.set $i (i64.const 0))
    (block $slot_done
      (loop $slot_loop
        (br_if $slot_done (i64.ge_u (local.get $i) (local.get $cnt)))
        (if (i64.ne (local.get $i) (i64.const 0))
          (then (local.set $pos (call $emit_byte (local.get $pos) (i32.const 44)))))
        (local.set $pos
          (call $emit_i64 (local.get $pos)
            (i64.load (i64.add (i64.const 0x10000) (i64.mul (local.get $i) (i64.const 8))))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $slot_loop)))
    (local.set $pos (call $emit_byte (local.get $pos) (i32.const 10)))
    (drop (call $sys_write (i32.const 1) (i64.const 0x11000) (local.get $pos))))

  (func $leaf (param $a i64) (result i64)
    (local $f f64) (local $g f32) (local $i i32)
    (local.set $f (f64.const 1.5))
    (local.set $g (f32.const 2.5))
    (local.set $i (i32.const 9))
    (call $log (i64.const 10))
    (local.set $a (i64.add (local.get $a) (call $fork)))
    (call $log (i64.const 11))
    (call $put (i64.const 4) (i64.trunc_f64_s (f64.mul (local.get $f) (f64.const 2))))
    (call $put (i64.const 5) (i64.trunc_f32_s (local.get $g)))
    (call $put (i64.const 6) (i64.extend_i32_s (local.get $i)))
    (local.get $a))
  (func $mid (param $a i64) (result i64)
    (local $t i64)
    (local.set $t (i64.const 100))
    (call $log (i64.const 20))
    (i64.add (local.get $t) (call $leaf (i64.add (local.get $a) (i64.const 1)))))
  (func $body_start
    (call $put (i64.const 0) (call $mid (i64.const 5)))
    (call $log (i64.const 30)))

  (func $_entry (export "_start")
    (call $body_start)
    (call $emit_summary)
    (drop (call $sys_exit_group (i32.const 0))))
  (@custom "submilli.target" "smli\02\00\00\00\00\00\00\00\00\00\00\00")
)
