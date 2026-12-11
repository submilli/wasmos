// Run by tests/node/check.py in an OS of 3 vCPUs and 2 GiB named `node-box`: what Node reads
// of its limits, from the cgroup (`/sys/fs/cgroup/cpu.max`, `cpu.weight`, `memory.max`,
// `memory.high`), `/proc/meminfo`, `/proc/stat` and `uname`.
import os from "node:os";
import v8 from "node:v8";

console.log(`availableParallelism ${os.availableParallelism()}`);
console.log(`cpus ${os.cpus().length}`);
console.log(`constrainedMemory ${process.constrainedMemory()}`);
console.log(`totalmem ${os.totalmem()}`);
console.log(`hostname ${os.hostname()}`);
// V8 sizes its heap from the constrained memory.
console.log(`heap within the limit ${v8.getHeapStatistics().heap_size_limit < process.constrainedMemory()}`);
