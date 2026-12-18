# PortGuard

A Next.js App Router tool for inspecting applications listening on local TCP/UDP ports and terminating them with one single action.

## Features

- **Live Port Inspection**: Lists open listening TCP & UDP ports using `ss` (with an `lsof` fallback) enriched with `ps` and `/proc/<pid>` metadata (derived app label, PID, PPID, user, bind address, exposure, RSS memory, CPU %, uptime, and full command line).
- **Port & App Filtering**: Search by single ports (`3000`), port lists (`3000, 5173`), port ranges (`3000-3010`), or app name/command/PID, plus quick presets (`Dev Servers`, `Databases`, `Web & Proxy`).
- **One-Single-Action Kill**:
  - Single-click **Kill** button on every killable row.
  - **Quick Kill by Port** bar to terminate whatever process holds specified port(s) or ranges immediately.
  - Multi-select **Kill Selected** and **Kill All Matching** bulk actions.
  - Configurable termination signal mode: `Auto (TERM → KILL)` (graceful `SIGTERM` first, escalates to `SIGKILL` if the process doesn't exit), `SIGTERM`, or `SIGKILL`.
- **Self & System Protection**: Automatically marks the running PortGuard server (`This App`) and unowned/root system sockets as protected so you cannot accidentally terminate the UI itself or send invalid PIDs (`<= 1`).

## Running Locally

```bash
pnpm dev
```

Open [http://localhost:3000](http://localhost:3000).

## Scripts

```bash
pnpm dev     # Start development server
pnpm build   # Build production bundle
pnpm start   # Start production server
pnpm lint    # Run ESLint
pnpm test    # Run unit tests
```

## API Endpoints

- `GET /api/ports` — Returns the live `PortsSnapshot` (supports optional `?q=` and `?protocol=tcp|udp|all` query params).
- `POST /api/ports/kill` — Terminates target processes by `pid`, `pids`, `targets`, or `ports`, with `mode` (`auto` | `SIGTERM` | `SIGKILL`).
