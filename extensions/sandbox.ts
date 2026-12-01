// Linux/Fedora. Pi provides the tool factory when it loads this extension.
import { spawn } from "node:child_process";
import { lstatSync, readlinkSync, realpathSync, statSync } from "node:fs";
import { constants, homedir } from "node:os";
import { basename, dirname, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import type { BashOperations, ExtensionAPI, ExtensionContext } from "@earendil-works/pi-coding-agent";

export const hiddenPaths = [
	".ssh", ".gnupg", ".codex", ".gemini", ".pi/agent/auth.json", ".pi/agent/sessions", ".pi/agent/trust.json",
	".claude/.credentials.json", ".claude/settings.json", ".claude/projects", ".claude.json",
	".config/gh", ".paseo", ".local/share/keyrings", ".netrc", ".npmrc", ".git-credentials", ".config/git/credentials",
	".aws", ".docker/config.json", ".mozilla", ".config/mozilla", ".config/google-chrome", ".config/chromium",
	".config/BraveSoftware", ".thunderbird", ".kube", ".cargo/credentials.toml", ".cargo/credentials", ".pypirc",
	".config/gcloud", ".azure", ".config/rclone", ".bash_history", ".zsh_history", ".local/share/fish/fish_history",
];
const sourceFile = fileURLToPath(import.meta.url);
const shellLauncher = join(dirname(sourceFile), "libexec/sandbox-shell");
export const mountedLauncher = "/tmp/.pi-sandbox-shell";
const inside = (path: string, root: string) => path === root || path.startsWith(root.endsWith(sep) ? root : root + sep);

// realpath on the existing prefix, even when several directories are still to be created.
// A dangling symlink is an existing directory entry with an ambiguous future destination.
function canonical(path: string): string {
	try { return realpathSync.native(path); }
	catch (error) {
		if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
		// A sibling command may just have created the mount point. A dangling
		// symlink still fails this second realpath and is never treated as absent.
		if (lstatSync(path, { throwIfNoEntry: false })) return realpathSync.native(path);
		return join(canonical(dirname(path)), basename(path));
	}
}

export function layout(cwd: string, home = homedir(), source = sourceFile) {
	const workspace = realpathSync.native(cwd);
	const realHome = realpathSync.native(home);
	const secrets = hiddenPaths.map(name => canonical(join(home, name)));
	// Paseo places worktrees below its private state directory. Reveal only the selected checkout.
	const worktrees = join(realHome, ".paseo/worktrees");
	const containsWorkspace = (secret: string) => inside(workspace, secret);
	if (workspace === "/" || workspace === "/home" || workspace === realHome || workspace === "/tmp" || inside(workspace, "/run") ||
		secrets.some(secret => containsWorkspace(secret) &&
			!(secret === dirname(worktrees) && workspace !== worktrees && inside(workspace, worktrees)))) {
		throw new Error("Unsafe sandbox workspace: " + workspace);
	}
	const git = join(workspace, ".git");
	const gitStat = lstatSync(git, { throwIfNoEntry: false });
	const guards = [join(workspace, ".pi"), ...(gitStat?.isDirectory() ? [join(git, "config"), join(git, "hooks")] : gitStat ? [git] : [])];
	const extension = realpathSync.native(source);
	const extDir = dirname(extension);
	for (const path of [extension, join(extDir, "sandbox-files.ts"), join(extDir, "libexec"), join(extDir, "../package.json")]) {
		if (path === workspace) throw new Error("Sandbox launcher directory cannot be the writable workspace");
		if (inside(path, workspace) && (path === extension || lstatSync(path, { throwIfNoEntry: false }))) guards.push(path);
	}
	return { workspace, home, secrets, guards };
}

type Layout = ReturnType<typeof layout>;

export function checkPath(tool: "read" | "write" | "edit", input: string, policy: Layout) {
	// Match Pi 1.7.0's resolveToCwd spellings before deciding on the actual destination.
	let path = input.replace(/[\u00a0\u2000-\u200a\u202f\u205f\u3000]/g, " ").replace(/^@/, "");
	if (path === "~" || path.startsWith("~/")) path = join(policy.home, path.slice(1));
	if (path.startsWith("file://")) path = fileURLToPath(path);
	const absolute = resolve(policy.workspace, path);
	// Resolve virtual files against the child namespace, never Pi's own /proc.
	if (["/proc", "/sys", "/dev", "/run"].some(root => inside(absolute, root))) {
		if (tool !== "read") throw new Error("Sandbox virtual filesystem is read-only for file tools");
		return { target: absolute, confirm: false };
	}
	const target = canonical(absolute);
	if (tool === "read") {
		const secret = policy.secrets.some(s => inside(target, s) &&
			!(inside(policy.workspace, s) && inside(target, policy.workspace)));
		if (secret) return { target, confirm: true };
		// Pin an existing spelling so Pi's missing-file Unicode fallback cannot open a different file.
		statSync(target);
		return { target, confirm: false };
	}
	const guarded = policy.guards.some(g => inside(absolute, g) || inside(target, canonical(g)));
	return { target, confirm: !inside(target, policy.workspace) || guarded ||
		policy.secrets.some(s => inside(target, s) && !inside(policy.workspace, s)) };
}

export function sandboxEnv(env: NodeJS.ProcessEnv) {
	return Object.entries(env).filter((pair): pair is [string, string] => pair[1] !== undefined &&
		/^(PATH|HOME|USER|LOGNAME|LANG|LANGUAGE|LC_[A-Z0-9_]+|TERM|SHELL|TMPDIR|COLORTERM)$/.test(pair[0]) &&
		!/TOKEN|KEY|SECRET|PASSWORD/i.test(pair[0]));
}

// Keep the resolver's regular file visible through /etc/resolv.conf, including
// symlink chains through /run. Never rebind a resolver directory full of sockets.
function runtimeMounts(): string[] {
	if (!statSync("/run", { throwIfNoEntry: false })) return [];
	const args = ["--tmpfs", "/run"];
	let path = "/etc/resolv.conf";
	if (lstatSync(path, { throwIfNoEntry: false })) {
		const target = realpathSync.native(path);
		if (!statSync(target).isFile()) throw new Error("Expected a regular resolv.conf");
		const destinations = new Set<string>();
		while (true) {
			if (inside(path, "/run")) destinations.add(path);
			path = join(realpathSync.native(dirname(path)), basename(path));
			if (inside(path, "/run")) destinations.add(path);
			if (!lstatSync(path).isSymbolicLink()) break;
			path = resolve(dirname(path), readlinkSync(path));
		}
		for (const dest of destinations) {
			if (inside(dest, "/run/user")) throw new Error("Refusing resolver file in /run/user");
			args.push("--ro-bind", target, dest);
		}
	}
	return [...args, "--remount-ro", "/run"];
}

export function sandboxPrefix(policy: Layout, cwd: string, network: boolean, env: NodeJS.ProcessEnv) {
	const { workspace, secrets, guards } = policy;
	const args = ["--clearenv", "--unshare-all", "--unshare-user", "--disable-userns", ...(network ? ["--share-net"] : []), "--die-with-parent", "--new-session",
		"--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc", "--tmpfs", "/tmp"];
	function mask(paths: string[]) {
		for (const path of new Set(paths)) {
			// A canonicalized secret can be inside another mask, e.g. via a symlink.
			if (paths.some(parent => parent !== path && inside(path, parent))) continue;
			const stat = statSync(path, { throwIfNoEntry: false });
			if (stat?.isDirectory()) {
				args.push("--tmpfs", path);
				// Create the Paseo worktree mountpoint before sealing its empty parent.
				if (inside(workspace, path)) args.push("--dir", workspace);
				args.push("--remount-ro", path);
			} else if (stat) args.push("--ro-bind", "/dev/null", path);
		}
	}
	mask(secrets.filter(s => !inside(s, workspace)));
	args.push("--bind", workspace, workspace);

	const pinned = new Set<string>([workspace]);
	for (const path of guards) {
		// Pin intermediate directories against renaming away a protected mount.
		const parents: string[] = [];
		for (let p = dirname(path); !pinned.has(p); p = dirname(p)) parents.unshift(p);
		for (const p of parents) {
			args.push("--bind", p, p);
			pinned.add(p);
		}
	}
	for (const path of guards) {
		if (canonical(path) !== path) throw new Error("Symlink in protected mount path: " + path);
		if (lstatSync(path, { throwIfNoEntry: false })) args.push("--ro-bind", path, path);
		else if (basename(path) === "config") args.push("--ro-bind", "/dev/null", path);
		else args.push("--tmpfs", path, "--remount-ro", path);
	}
	mask(secrets.filter(s => inside(s, workspace)));
	args.push(...runtimeMounts(), "--ro-bind", shellLauncher, mountedLauncher);
	for (const [name, value] of sandboxEnv(env)) args.push("--setenv", name, value);
	return [...args, "--chdir", realpathSync.native(cwd)];
}

export function bwrapArgs(policy: Layout, cwd: string, network: boolean, command: string, env: NodeJS.ProcessEnv) {
	return [...sandboxPrefix(policy, cwd, network, env), "--", mountedLauncher, command];
}

export function sandboxOperations(getPolicy: () => Layout, network: () => boolean,
	blocked: (reason: string) => void, binary = "/usr/bin/bwrap"): BashOperations {
	return { async exec(command, cwd, { env, signal, timeout, onData }) {
		try {
			if (signal?.aborted) throw new Error("aborted");
			if (timeout !== undefined && !(timeout > 0 && timeout * 1000 <= 2147483647)) throw new Error("Invalid bash timeout");
			const args = bwrapArgs(getPolicy(), cwd, network(), command, env ?? process.env);
			// No host shell, inherited environment, or fallback. Killing bwrap kills the PID namespace.
			const child = spawn(binary, args, { env: {}, cwd: "/", stdio: ["ignore", "pipe", "pipe"] });
			const kill = () => { child.kill("SIGKILL"); };
			signal?.addEventListener("abort", kill, { once: true });
			let expired = false;
			const timer = timeout === undefined ? undefined : setTimeout(() => { expired = true; kill(); }, timeout * 1000);
			child.stdout.on("data", onData);
			let diagnostic = false;
			child.stderr.on("data", (data: Buffer) => {
				if (/^(bwrap|sandbox-shell):/.test(data.subarray(0, 16).toString())) diagnostic = true;
				onData(data);
			});
			try {
				const exitCode = await new Promise<number>((ok, fail) => {
					child.once("error", fail);
					child.once("close", (code, sig) => ok(code ?? (sig ? 128 + (constants.signals[sig] ?? 0) : 1)));
				});
				if (signal?.aborted) throw new Error("aborted");
				if (expired) throw new Error(`timeout:${timeout}`);
				if (exitCode && diagnostic) blocked("bwrap or sandbox-shell reported an error (see command output)");
				return { exitCode };
			} finally {
				clearTimeout(timer);
				signal?.removeEventListener("abort", kill);
			}
		} catch (error) {
			blocked(String(error));
			throw error;
		}
	} };
}

const key = Symbol.for("nobadwords.pi.sandbox.reload");
type Session = { network: boolean; lastBlock: string };
const memory = globalThis as typeof globalThis & { [key]?: WeakMap<ExtensionContext["sessionManager"], Session> };
const reloading = memory[key] ??= new WeakMap();

export default async function sandbox(pi: ExtensionAPI) {
	const { createBashToolDefinition } = await import("@earendil-works/pi-coding-agent");
	let state: Session = { network: true, lastBlock: "none" };
	let workspace: string | undefined;
	const policy = () => {
		if (!workspace) throw new Error("Sandbox session has not started");
		return layout(workspace);
	};
	const block = (reason: string) => {
		state.lastBlock = reason;
		return { block: true, reason };
	};
	const operations = sandboxOperations(policy, () => state.network, block);
	pi.registerTool(createBashToolDefinition(process.cwd(), { operations, exposeSessionEnvironment: false }));
	pi.on("user_bash", () => ({ operations }));

	const { registerSandboxFiles } = await import("./sandbox-files.ts");
	await registerSandboxFiles(pi, policy, block);

	const label = () => `Sandbox · net ${state.network ? "on" : "off"}`;
	const footer = (ctx: ExtensionContext) => { if (ctx.hasUI) ctx.ui.setStatus("sandbox", label()); };
	pi.on("session_start", (event, ctx) => {
		workspace = ctx.cwd;
		state = (event.reason === "reload" && reloading.get(ctx.sessionManager)) || { network: true, lastBlock: "none" };
		reloading.delete(ctx.sessionManager);
		footer(ctx);
	});
	pi.on("session_shutdown", (event, ctx) => {
		if (event.reason === "reload") reloading.set(ctx.sessionManager, state);
		workspace = undefined;
	});
	pi.registerCommand("sandbox", {
		description: "Show sandbox status or switch session networking on/off",
		handler: async (args, ctx) => {
			const action = args.trim();
			if (action === "net on" || action === "net off") state.network = action === "net on";
			else if (action && action !== "status") return ctx.ui.notify("Usage: /sandbox status | net on | net off", "warning");
			footer(ctx);
			ctx.ui.notify(`${label()}\nWorkspace: ${workspace}\nHidden paths (configured): ${hiddenPaths.length}\nLast block: ${state.lastBlock}`, "info");
		},
	});
}
