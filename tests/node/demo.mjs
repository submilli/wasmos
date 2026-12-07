// Run by tests/node/check.py under the kernel: a file, a child process and HTTP over loopback.
import { readFileSync } from "node:fs";
import { execFile } from "node:child_process";
import { createServer } from "node:http";
import { promisify } from "node:util";

const input = readFileSync("/work/input.txt", "utf8");
console.log(`file: ${JSON.stringify(input)}`);

const child = await promisify(execFile)(process.execPath, ["-e", "process.stdout.write('child ok')"]);
console.log(`child process: ${JSON.stringify(child.stdout)}`);

const server = createServer((req, res) => res.end(`hello ${req.method} ${req.url}`));
await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();
// fetch() parses HTTP with llhttp compiled to WebAssembly, so this also runs V8's WebAssembly.
const response = await fetch(`http://127.0.0.1:${port}/ping`);
console.log(`http: ${response.status} ${JSON.stringify(await response.text())}`);
server.close();
