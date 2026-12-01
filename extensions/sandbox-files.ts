import { spawn } from "node:child_process";
import { closeSync, constants, fstatSync, openSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";
import { checkPath, type layout, mountedLauncher, sandboxPrefix } from "./sandbox.ts";

type Policy = ReturnType<typeof layout>;
type FileTool = "read" | "write" | "edit";
type Grant = { target: string; fd: number; parent: boolean; writable: boolean };
const worker = fileURLToPath(new URL("./libexec/file-io.mjs", import.meta.url));
const grantMount = "/tmp/.pi-file-grant";

// O_PATH pins identity without opening file contents on the host. Walk one
// component at a time so even an intermediate directory cannot turn into a symlink.
function pin(path: string) {
	const flags = 0o10000000 | constants.O_NOFOLLOW;
	let fd = openSync("/", flags | constants.O_DIRECTORY);
	try {
		for (const part of path.split("/").filter(Boolean)) {
			const next = openSync(`/proc/self/fd/${fd}/${part}`, flags);
			closeSync(fd);
			fd = next;
			if (fstatSync(fd).isSymbolicLink()) throw new Error("Sandbox target changed to a symlink");
		}
		return fd;
	} catch (error) { closeSync(fd); throw error; }
}

export function pinGrant(target: string, tool: FileTool): Grant {
	if (["/proc", "/dev", "/sys", "/run"].some(root => target === root || target.startsWith(root + "/"))) {
		throw new Error("Sandbox cannot grant host virtual or runtime files");
	}
	let fd: number;
	let parent = false;
	try { fd = pin(target); }
	catch (error) {
		if (tool !== "write" || (error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
		fd = pin(dirname(target));
		parent = true;
	}
	try {
		const stat = fstatSync(fd);
		if (parent ? !stat.isDirectory() : !stat.isFile()) throw new Error("Grant requires a regular file or its exact parent");
		return { target, fd, parent, writable: tool !== "read" };
	} catch (error) { closeSync(fd); throw error; }
}

// Keep stdout binary and backpressured. Never mix launcher diagnostics with user data.
export function fileIO(policy: Policy, path: string, signal?: AbortSignal, grant?: Grant, sdkDir?: string) {
	if (grant && grant.target !== path) throw new Error("Grant does not match this file");
	const actual = grant ? (grant.parent ? join(grantMount, basename(path)) : grantMount) : path;
	async function* chunks(op: string, content?: string) {
		signal?.throwIfAborted();
		const args = sandboxPrefix(policy, policy.workspace, false, { PATH: "/usr/bin:/bin", HOME: policy.home, LANG: "C.UTF-8" });
		args.push("--ro-bind", worker, "/tmp/.pi-file-io.mjs", "--setenv", "PI_IO_PATH", op === "mkdir" ? dirname(actual) : actual,
			"--setenv", "PI_IO_OP", op);
		if (grant) {
			args.push(grant.writable ? "--bind-fd" : "--ro-bind-fd", "3", grantMount);
			if (grant.parent) args.push("--setenv", "PI_IO_NEW", "1");
		}
		if (op === "mime") args.push("--ro-bind", join(sdkDir!, "dist/utils/mime.js"), "/tmp/.pi-mime.mjs");
		if (["ls", "find", "grep"].includes(op)) args.push("--ro-bind", sdkDir!, "/tmp/.pi-sdk",
			"--setenv", "PI_OFFLINE", "1", "--setenv", "PI_CODING_AGENT_DIR", "/tmp/.pi-agent");
		args.push("--", mountedLauncher, "--exec", "/usr/bin/node", "/tmp/.pi-file-io.mjs");
		const child = spawn("/usr/bin/bwrap", args, { cwd: "/", env: {}, stdio: ["pipe", "pipe", "pipe", grant?.fd ?? "ignore"] });
		let diagnostic = "";
		let failure: Error | undefined;
		const closed = new Promise<number | null>(done => {
			child.once("error", err => { failure = err; });
			child.once("close", done);
		});
		const kill = () => { child.kill("SIGKILL"); };
		child.stderr!.on("data", data => { if (diagnostic.length < 16384) diagnostic += data.toString(); });
		child.stdin!.on("error", err => { if ((err as NodeJS.ErrnoException).code !== "EPIPE") failure = err; });
		signal?.addEventListener("abort", kill, { once: true });
		child.stdin!.end(content);
		try {
			for await (const data of child.stdout!) yield data as Buffer;
			const code = await closed;
			signal?.throwIfAborted();
			if (failure) throw failure;
			if (code !== 0) {
				let detail;
				try { detail = JSON.parse(diagnostic); } catch { /* bwrap or shell diagnostic */ }
				throw Object.assign(new Error(detail?.message ?? (diagnostic.trim() || "Sandbox file worker failed")), { code: detail?.code });
			}
		} finally {
			signal?.removeEventListener("abort", kill);
			kill();
			await closed;
		}
	}
	async function collect(op: string, content?: string) {
		const data: Buffer[] = [];
		for await (const chunk of chunks(op, content)) data.push(chunk);
		return Buffer.concat(data);
	}
	// Bind every operation to this call's selected path. Pi may perform filename
	// fallback/metadata lookups on the host, but cannot redirect an I/O operation.
	return {
		readFile: () => collect("read"),
		createReadStream: () => chunks("read"),
		detectImageMimeType: async () => (await collect("mime")).toString() || null,
		access: async () => { await collect("access"); },
		editAccess: async () => { await collect("edit-access"); },
		mkdir: async () => { if (!grant) await collect("mkdir"); },
		writeFile: async (_: string, content: string) => { await collect("write", content); },
		search: async (name: string, args: unknown) => JSON.parse((await collect(name, JSON.stringify(args))).toString()),
	};
}

export async function registerSandboxFiles(pi: ExtensionAPI, getPolicy: () => Policy, block: (reason: string) => { reason: string }) {
	const sdk = await import("@earendil-works/pi-coding-agent");
	const cwd = process.cwd();
	const sdkDir = sdk.getPackageDir();
	let lastDialog: Promise<unknown> = Promise.resolve();

	async function run<T>(tool: FileTool, path: string, signal: AbortSignal | undefined, ctx: ExtensionContext,
		execute: (path: string, io: ReturnType<typeof fileIO>, workspace: string) => Promise<T>) {
		const policy = getPolicy();
		let grant: Grant | undefined;
		try {
			const { target, confirm } = checkPath(tool, path, policy);
			if (confirm) {
				const denied = `Sandbox denied ${tool} on ${JSON.stringify(target)}`;
				if (!ctx.hasUI || !["rpc", "tui"].includes(ctx.mode)) throw new Error(denied);
				// Ask before pinning so a declined prompt never probes host existence or holds an FD.
				const dialog = lastDialog.then(() => {
					signal?.throwIfAborted();
					return ctx.ui.confirm("Sandbox permission", `Allow ${tool} on ${JSON.stringify(target)}?`, signal ? { signal } : {});
				});
				lastDialog = dialog.catch(() => {});
				if (await dialog !== true) throw new Error(denied);
				grant = pinGrant(target, tool);
			}
			signal?.throwIfAborted();
			return await execute(pathToFileURL(target).href, fileIO(policy, target, signal, grant, sdkDir), policy.workspace);
		} catch (err) {
			block(err instanceof Error ? err.message : String(err));
			throw err;
		} finally { if (grant) closeSync(grant.fd); }
	}

	const read = sdk.createReadToolDefinition(cwd);
	pi.registerTool({ ...read, execute: (id, args, signal, update, ctx) => run("read", args.path, signal, ctx, (path, operations, workspace) =>
		sdk.createReadToolDefinition(workspace, { operations, autoResizeImages: pi.getSettings().images?.autoResize ?? true })
			.execute(id, { ...args, path }, signal, update, ctx)) });
	pi.registerTool({ ...sdk.createWriteToolDefinition(cwd), execute: (id, args, signal, update, ctx) => run("write", args.path, signal, ctx, (path, operations, workspace) =>
		sdk.createWriteToolDefinition(workspace, { operations }).execute(id, { ...args, path }, signal, update, ctx)) });
	const edit = sdk.createEditToolDefinition(cwd);
	pi.registerTool({ ...edit,
		// Pi's eager TUI diff preview reads the original on the host before approval.
		// Render the header now and let renderResult display the actual sandbox diff.
		renderCall: (args, theme, context) => edit.renderCall!({ path: args.path, edits: [] }, theme, context),
		execute: (id, args, signal, update, ctx) => run("edit", args.path, signal, ctx, (path, io, workspace) =>
			sdk.createEditToolDefinition(workspace, { operations: { ...io, access: io.editAccess } })
				.execute(id, { ...args, path }, signal, update, ctx)) });
	const search = (name: string) => async (_id: string, args: unknown, signal?: AbortSignal) => {
		try { return await fileIO(getPolicy(), "/", signal, undefined, sdkDir).search(name, args); }
		catch (err) { block(err instanceof Error ? err.message : String(err)); throw err; }
	};
	pi.registerTool({ ...sdk.createLsToolDefinition(cwd), defaultActive: false, execute: search("ls") });
	pi.registerTool({ ...sdk.createFindToolDefinition(cwd), defaultActive: false, execute: search("find") });
	pi.registerTool({ ...sdk.createGrepToolDefinition(cwd), defaultActive: false, execute: search("grep") });
	pi.on("tool_call", event => {
		if (event.toolName === "powershell") return { ...block("Sandbox has no PowerShell backend. Use bash."), block: true };
	});
}
