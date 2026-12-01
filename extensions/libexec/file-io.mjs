// Only this trusted program runs in a file grant namespace. Paths and contents are data.
import { constants as fs } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { pipeline } from "node:stream/promises";
import { buffer } from "node:stream/consumers";

const op = process.env.PI_IO_OP;
const path = process.env.PI_IO_PATH.replace(/^\/proc\/self(?=\/|$)/, "/proc/" + process.pid);
const directoryFlags = 0o10000000 /* Linux O_PATH */ | fs.O_DIRECTORY | fs.O_NOFOLLOW;

async function directory(path, create) {
	let parent = await open("/", directoryFlags);
	try {
		for (const part of path.split("/").filter(Boolean)) {
			const next = join("/proc/self/fd", String(parent.fd), part);
			if (create) {
				try { await mkdir(next); }
				catch (err) { if (err.code !== "EEXIST") throw err; }
			}
			const child = await open(next, directoryFlags);
			await parent.close();
			parent = child;
		}
		return parent;
	} catch (err) { await parent.close(); throw err; }
}

async function fileIO() {
	// Receive all bytes before opening a destination for truncation.
	const input = op === "write" ? await buffer(process.stdin) : undefined;
	const parent = await directory(op === "mkdir" ? path : dirname(path), op === "mkdir");
	try {
		if (op === "mkdir") return;
		let flags = fs.O_RDONLY;
		if (op === "edit-access") flags = fs.O_RDWR;
		if (op === "write") flags = fs.O_WRONLY | fs.O_CREAT | (process.env.PI_IO_NEW ? fs.O_EXCL : 0);
		const handle = await open(join("/proc/self/fd", String(parent.fd), basename(path)), flags | fs.O_NOFOLLOW | fs.O_NONBLOCK);
		try {
			const stat = await handle.stat();
			if (!stat.isFile()) throw new Error("Expected a regular file");
			if (op === "write") {
				await handle.truncate(0);
				await handle.writeFile(input);
			} else if (op === "mime") {
				const { detectSupportedImageMimeTypeFromFile } = await import("file:///tmp/.pi-mime.mjs");
				process.stdout.write(await detectSupportedImageMimeTypeFromFile("/proc/self/fd/" + handle.fd) ?? "");
			} else if (op === "read") {
				const end = stat.size > 0 ? stat.size - 1 : undefined;
				await pipeline(handle.createReadStream({ end }), process.stdout);
			} else if (op !== "access" && op !== "edit-access") throw new Error("Unknown file operation");
		} finally { await handle.close(); }
	} finally { await parent.close(); }
}

async function search() {
	const sdk = await import("file:///tmp/.pi-sdk/dist/bundle/index.js");
	const factory = { ls: sdk.createLsTool, grep: sdk.createGrepTool, find: sdk.createFindTool }[op];
	const args = JSON.parse((await buffer(process.stdin)).toString());
	const result = await factory(process.cwd()).execute("sandbox", args);
	process.stdout.write(JSON.stringify(result));
}

try {
	if (["ls", "grep", "find"].includes(op)) await search();
	else await fileIO();
} catch (error) {
	console.error(JSON.stringify({ code: error.code, message: error.message }));
	process.exitCode = 1;
}
