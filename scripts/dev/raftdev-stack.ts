/** Pause and resume this raftdev environment without reseeding or deleting data. */
import { spawnSync } from "node:child_process";
import { createECDH } from "node:crypto";
import { closeSync, existsSync, mkdirSync, openSync, readFileSync, renameSync, writeFileSync, chmodSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join } from "node:path";
import { connect } from "node:net";
import { fileURLToPath } from "node:url";

const root = dirname(dirname(dirname(fileURLToPath(import.meta.url))));
const name = basename(root);
const session = `slock-${name}`;
const stateDir = join(root, ".slockdev", name);
const stateFile = join(stateDir, "persistent-session.json");
const vapidFile = join(stateDir, "vapid-keys.json");
const computerHome = join(homedir(), ".raft-computer-obsidian");
const computer = join(computerHome, "bin", "raft-computer");
const serverPort = 13072;
const webPort = 15244;
const requiredContainers = [`slock-dev-${name}-pg`, `slock-dev-${name}-redis`, `slock-dev-${name}-rustfs`];
const optionalContainers = [`slock-dev-${name}-risingwave`, `slock-dev-${name}-otelcol`];

type Window = { name: string; command: string; cwd: string };
type SavedSession = { version: 1; name: string; windows: Window[] };
type VapidKeys = { publicKey: string; privateKey: string };
const vapidSubject = "mailto:contact@raft.build";

function run(command: string, args: string[], options: { check?: boolean; capture?: boolean; env?: NodeJS.ProcessEnv } = {}) {
  const result = spawnSync(command, args, {
    encoding: "utf8",
    stdio: options.capture ? "pipe" : "inherit",
    env: options.env,
  });
  if (result.error) throw result.error;
  if (options.check !== false && result.status !== 0) {
    throw new Error(`${command} ${args[0] ?? ""} failed (exit ${result.status ?? "unknown"})`);
  }
  return { status: result.status ?? 1, stdout: result.stdout ?? "" };
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const hasSession = () => run("tmux", ["has-session", "-t", session], { check: false, capture: true }).status === 0;
const containerExists = (container: string) =>
  run("docker", ["container", "inspect", container], { check: false, capture: true }).status === 0;
const containerRunning = (container: string) =>
  run("docker", ["inspect", "-f", "{{.State.Running}}", container], { check: false, capture: true }).stdout.trim() === "true";

async function ensureDocker(): Promise<void> {
  if (run("docker", ["info"], { check: false, capture: true }).status === 0) return;
  if (process.platform === "darwin") {
    console.log("Starting Docker Desktop...");
    run("open", ["-a", "Docker"], { check: false });
    for (let i = 0; i < 90; i++) {
      if (run("docker", ["info"], { check: false, capture: true }).status === 0) return;
      await sleep(2000);
    }
  }
  throw new Error("Docker is unavailable; start Docker Desktop and retry make start");
}

function decodeTmuxCommand(quoted: string): string {
  // tmux presents pane_start_command as one double-quoted shell word. Decode
  // that display layer before passing the command back as one argv item.
  if (!quoted.startsWith('"') || !quoted.endsWith('"')) {
    throw new Error("Unexpected tmux pane_start_command format");
  }
  let decoded = "";
  for (let i = 1; i < quoted.length - 1; i++) {
    const char = quoted[i];
    if (char !== "\\") { decoded += char; continue; }
    const next = quoted[++i];
    if (next === undefined || i >= quoted.length - 1) throw new Error("Invalid quoted tmux command");
    decoded += ['"', "\\", "$", "`"].includes(next) ? next : `\\${next}`;
  }
  return decoded;
}

function saveSession(): void {
  if (run("tmux", ["has-session", "-t", `${session}:janitor`], { check: false, capture: true }).status === 0) {
    run("tmux", ["kill-window", "-t", `${session}:janitor`]);
  }
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, "idle-ttl-seconds"), "0\n");
  const listing = run("tmux", ["list-windows", "-t", session, "-F", "#{window_index}\t#{window_name}"], { capture: true }).stdout;
  const windows: Window[] = listing.trim().split("\n").map((line) => {
    const [index, windowName] = line.split("\t");
    if (!index || !windowName) throw new Error("Invalid tmux window listing");
    const target = `${session}:${index}`;
    const command = run("tmux", ["display-message", "-p", "-t", target, "#{pane_start_command}"], { capture: true }).stdout.trimEnd();
    const cwd = run("tmux", ["display-message", "-p", "-t", target, "#{pane_current_path}"], { capture: true }).stdout.trim();
    if (!command || !cwd) throw new Error(`Cannot save tmux window ${windowName}`);
    decodeTmuxCommand(command);
    return { name: windowName, command, cwd };
  });
  if (windows[0]?.name !== "server") throw new Error("Expected the raftdev server as the first tmux window");
  const data: SavedSession = { version: 1, name, windows };
  const temporary = `${stateFile}.tmp`;
  const fd = openSync(temporary, "w", 0o600);
  try { writeFileSync(fd, JSON.stringify(data)); } finally { closeSync(fd); }
  renameSync(temporary, stateFile);
  chmodSync(stateFile, 0o600);
  console.log(`Saved ${windows.length} process commands in ${stateFile}`);
}

function loadSession(): Window[] {
  const data = JSON.parse(readFileSync(stateFile, "utf8")) as SavedSession;
  if (data.version !== 1 || data.name !== name || !Array.isArray(data.windows) || data.windows[0]?.name !== "server") {
    throw new Error(`Invalid saved session in ${stateFile}`);
  }
  return data.windows;
}

function ensureVapidKeys(): VapidKeys {
  if (existsSync(vapidFile)) {
    const keys = JSON.parse(readFileSync(vapidFile, "utf8")) as VapidKeys;
    if (!/^[A-Za-z0-9_-]{87}$/.test(keys.publicKey) || !/^[A-Za-z0-9_-]{43}$/.test(keys.privateKey)) {
      throw new Error(`Invalid VAPID keypair in ${vapidFile}`);
    }
    return keys;
  }
  const ecdh = createECDH("prime256v1");
  ecdh.generateKeys();
  const keys: VapidKeys = {
    publicKey: ecdh.getPublicKey("base64url", "uncompressed"),
    privateKey: ecdh.getPrivateKey("base64url"),
  };
  mkdirSync(stateDir, { recursive: true });
  const fd = openSync(vapidFile, "wx", 0o600);
  try { writeFileSync(fd, JSON.stringify(keys)); } finally { closeSync(fd); }
  console.log(`Created local web push keys in ${vapidFile}`);
  return keys;
}

function withVapidKeys(command: string, keys: VapidKeys): string {
  const values = [
    ["VAPID_PUBLIC_KEY", keys.publicKey],
    ["VAPID_PRIVATE_KEY", keys.privateKey],
    ["VAPID_SUBJECT", vapidSubject],
  ] as const;
  let updated = command;
  for (const [key, value] of values) {
    updated = updated.replace(new RegExp(`${key}=[^\\s'\"]+`, "g"), `${key}=${value}`);
  }
  const missing = values.filter(([key]) => !updated.includes(`${key}=`));
  return missing.length
    ? `${missing.map(([key, value]) => `${key}=${value}`).join(" ")} ${updated}`
    : updated;
}

function withComputerVersion(command: string): string {
  if (!command.includes("pnpm --filter @botiverse/raft-daemon dev --")) return command;
  const { version } = JSON.parse(readFileSync(join(root, "packages/computer/package.json"), "utf8"));
  if (typeof version !== "string" || !/^\d+\.\d+\.\d+(?:-[\w.-]+)?$/.test(version)) {
    throw new Error("Invalid workspace Computer version");
  }
  return command.includes("--computer-version ")
    ? command.replace(/--computer-version (?:'[^']*'|"[^"]*"|[^\s;]+)/, `--computer-version ${version}`)
    : command.replace(" --server-url ", ` --computer-version ${version} --server-url `);
}

function portOpen(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = connect({ host: "127.0.0.1", port });
    const finish = (open: boolean) => { socket.destroy(); resolve(open); };
    socket.setTimeout(1000);
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
    socket.once("timeout", () => finish(false));
  });
}

async function waitForPort(port: number): Promise<void> {
  for (let i = 0; i < 90; i++) {
    if (await portOpen(port)) return;
    await sleep(1000);
  }
  throw new Error(`Nothing listened on localhost:${port}; inspect ./raftdev logs`);
}

function computerCommand(verb: "start" | "stop" | "status"): void {
  if (!existsSync(computer)) return;
  const env = { ...process.env, RAFT_HOME: computerHome, RAFT_COMPUTER_INSTALL_DIR: dirname(computer) };
  run(computer, verb === "start" ? [verb, "/obsidian"] : [verb], { env, check: verb !== "status" });
}

async function start(): Promise<void> {
  await ensureDocker();
  const vapidKeys = ensureVapidKeys();
  if (hasSession()) {
    const runningCommand = run("tmux", ["display-message", "-p", "-t", `${session}:server`, "#{pane_start_command}"], { capture: true }).stdout;
    if (!runningCommand.includes(`VAPID_PUBLIC_KEY=${vapidKeys.publicKey}`)) {
      console.log("Restarting the local stack to apply web push keys...");
      await stop();
      await start();
      return;
    }
    const daemonCommand = run("tmux", ["display-message", "-p", "-t", `${session}:daemon`, "#{pane_start_command}"], { capture: true }).stdout.trimEnd();
    const decodedDaemon = decodeTmuxCommand(daemonCommand);
    const updatedDaemon = withComputerVersion(decodedDaemon);
    if (updatedDaemon !== decodedDaemon) {
      run("tmux", ["respawn-window", "-k", "-t", `${session}:daemon`, "-c", root, updatedDaemon]);
    }
    saveSession();
    await waitForPort(serverPort);
    await waitForPort(webPort);
    computerCommand("start");
    console.log("Raft development environment is already running.");
    return;
  }
  if (!existsSync(stateFile)) {
    if (requiredContainers.some(containerExists)) throw new Error("Existing containers have data but no saved session; refusing to reseed them");
    run(join(root, "raftdev"), ["start"], { env: {
      ...process.env,
      RAFTDEV_COMPUTER: "1", SLOCKDEV_IDLE_TTL_SECONDS: "0", SLOCKDEV_TUNNEL: "0",
      VAPID_PUBLIC_KEY: vapidKeys.publicKey,
      VAPID_PRIVATE_KEY: vapidKeys.privateKey,
      VAPID_SUBJECT: vapidSubject,
    } });
    saveSession();
  } else {
    const windows = loadSession();
    for (const container of requiredContainers) {
      if (!containerExists(container)) throw new Error(`Missing data container ${container}; refusing to recreate or reseed`);
      if (!containerRunning(container)) run("docker", ["start", container]);
    }
    for (const container of optionalContainers) {
      if (containerExists(container) && !containerRunning(container) && !container.endsWith("-otelcol")) {
        run("docker", ["start", container]);
      }
    }
    for (let i = 0; i < 60; i++) {
      if (run("docker", ["exec", requiredContainers[0]!, "pg_isready", "-U", "postgres"], { check: false, capture: true }).status === 0) break;
      if (i === 59) throw new Error("PostgreSQL did not become ready");
      await sleep(1000);
    }
    for (const [index, window] of windows.entries()) {
      const args = index === 0
        ? ["new-session", "-d", "-s", session]
        : ["new-window", "-t", session];
      const command = withComputerVersion(decodeTmuxCommand(window.command));
      args.push("-n", window.name, "-c", window.cwd,
        window.name === "server" ? withVapidKeys(command, vapidKeys) : command);
      run("tmux", args);
    }
  }
  await waitForPort(serverPort);
  await waitForPort(webPort);
  computerCommand("start");
  console.log("Raft development environment and Computer are running.");
}

async function stop(): Promise<void> {
  if (hasSession()) saveSession();
  computerCommand("stop");
  if (hasSession()) run("tmux", ["kill-session", "-t", session]);
  await ensureDocker();
  for (const container of [...requiredContainers, ...optionalContainers].reverse()) {
    if (containerRunning(container)) run("docker", ["stop", container]);
  }
  console.log("Processes stopped. Docker containers, volumes, database, and Raft state were kept.");
}

function status(): void {
  console.log(`tmux session: ${hasSession() ? "running" : "stopped"}`);
  for (const container of [...requiredContainers, ...optionalContainers]) {
    if (containerExists(container)) console.log(`${container}: ${containerRunning(container) ? "running" : "stopped"}`);
  }
  console.log(`saved process commands: ${existsSync(stateFile) ? "yes" : "no"}`);
  computerCommand("status");
}

const command = process.argv[2];
try {
  if (command === "start") await start();
  else if (command === "stop") await stop();
  else if (command === "status") status();
  else throw new Error("Usage: raftdev-stack.ts {start|stop|status}");
} catch (error) {
  console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
  process.exitCode = 1;
}
