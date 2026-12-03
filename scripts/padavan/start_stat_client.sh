#!/bin/sh
# Padavan startup and watchdog script for stat_client (stat_client_go Router Edition)
# Install:
#   cp scripts/padavan/start_stat_client.sh /etc/storage/start_stat_client.sh
#   chmod +x /etc/storage/start_stat_client.sh
#   mtd_storage.sh save
# Usage:
#   /etc/storage/start_stat_client.sh {start|stop|restart|status}

set -u

# Do not inherit ambient POSIX login $USER (e.g., root/admin) as stat_client's -u value.
# Preserve USER="..." inside CONF_FILE and SSR_USER="..." from environment, then restore $USER.
_saved_env_user="${USER:-}"
USER=""

# Optional persistent configuration file in Padavan NVRAM storage
CONF_FILE="${CONF_FILE:-/etc/storage/stat_client.conf}"
if [ -n "$CONF_FILE" ] && [ -r "$CONF_FILE" ]; then
	. "$CONF_FILE"
fi

if [ -n "$USER" ]; then
	CLIENT_USER="$USER"
elif [ -n "${SSR_USER:-}" ]; then
	CLIENT_USER="$SSR_USER"
else
	CLIENT_USER="h1"
fi

if [ -n "$_saved_env_user" ]; then
	USER="$_saved_env_user"
else
	unset USER
fi
unset _saved_env_user

# --- Configuration Defaults (override via /etc/storage/stat_client.conf or env) ---
ADDR="${ADDR:-http://127.0.0.1:8080/report}"
PASS="${PASS:-p1}"
GID="${GID:-}"
ALIAS="${ALIAS:-}"
HOST_TYPE="${HOST_TYPE:-padavan}"
LOCATION="${LOCATION:-}"
INTERVAL="${INTERVAL:-1}"
SYS_ID_FILE="${SYS_ID_FILE:-/etc/storage/stat_client_sys_id}"
MEM_LIMIT="${MEM_LIMIT:-8MiB}"
IFACE="${IFACE:-}"
EXCLUDE_IFACE="${EXCLUDE_IFACE:-}"
CA_CERT="${CA_CERT:-}"
INSECURE="${INSECURE:-0}"
USE_JSON="${USE_JSON:-0}"
DISABLE_TUPD="${DISABLE_TUPD:-0}"
DISABLE_PING="${DISABLE_PING:-0}"
DISABLE_EXTRA="${DISABLE_EXTRA:-0}"
DISABLE_NOTIFY="${DISABLE_NOTIFY:-0}"

PID_FILE="${PID_FILE:-/var/run/stat_client.pid}"
WATCHDOG_PID_FILE="${WATCHDOG_PID_FILE:-/var/run/stat_client_watchdog.pid}"
LOG_FILE="${LOG_FILE:-/tmp/stat_client.log}"
RESPAWN_DELAY="${RESPAWN_DELAY:-5}"

# Prefer persistent /etc/storage/stat_client, fall back to /tmp/stat_client
if [ -z "${BIN:-}" ]; then
	if [ -x /etc/storage/stat_client ]; then
		BIN="/etc/storage/stat_client"
	elif [ -x /tmp/stat_client ]; then
		BIN="/tmp/stat_client"
	else
		BIN="/etc/storage/stat_client"
	fi
fi

read_pid() {
	_pf="$1"
	[ -f "$_pf" ] || return 1
	_val=$(cat "$_pf" 2>/dev/null || true)
	case "$_val" in
		''|0*|1|*[!0-9]*)
			return 1
			;;
	esac
	printf '%s\n' "$_val"
	return 0
}

is_pid_running() {
	_ipr_pf="$1"
	_ipr_pid=$(read_pid "$_ipr_pf") || return 1
	kill -0 "$_ipr_pid" 2>/dev/null
}

wait_pid_exit() {
	_target_pid="$1"
	_max_sec="$2"
	_waited=0
	while [ "$_waited" -lt "$_max_sec" ]; do
		if ! kill -0 "$_target_pid" 2>/dev/null; then
			return 0
		fi
		sleep 1
		_waited=$((_waited + 1))
	done
	kill -0 "$_target_pid" 2>/dev/null && return 1
	return 0
}

stop_pid() {
	_sp_pid="$1"
	_sp_grace="$2"
	[ -n "$_sp_pid" ] || return 0
	if ! kill -0 "$_sp_pid" 2>/dev/null; then
		return 0
	fi
	_stopped_any=1
	kill -TERM "$_sp_pid" 2>/dev/null || true
	if wait_pid_exit "$_sp_pid" "$_sp_grace"; then
		return 0
	fi
	kill -KILL "$_sp_pid" 2>/dev/null || true
	wait_pid_exit "$_sp_pid" 2
}

do_start() {
	if is_pid_running "$WATCHDOG_PID_FILE" || is_pid_running "$PID_FILE"; then
		if is_pid_running "$PID_FILE"; then
			_running_pid=$(read_pid "$PID_FILE" 2>/dev/null || echo "?")
		else
			_running_pid=$(read_pid "$WATCHDOG_PID_FILE" 2>/dev/null || echo "?")
		fi
		printf 'stat_client is already running (pid=%s)\n' "$_running_pid"
		return 0
	fi

	if [ ! -x "$BIN" ]; then
		printf 'ERROR: stat_client binary not found or not executable: %s\n' "$BIN" >&2
		printf 'Place stat_client at /etc/storage/stat_client or /tmp/stat_client (or set BIN=...)\n' >&2
		return 1
	fi

	_pid_dir=$(dirname "$PID_FILE")
	_wd_dir=$(dirname "$WATCHDOG_PID_FILE")
	_log_dir=$(dirname "$LOG_FILE")
	mkdir -p "$_pid_dir" "$_wd_dir" "$_log_dir" 2>/dev/null || true

	set -- -a "$ADDR" -p "$PASS" --interval "$INTERVAL"

	if [ -n "$GID" ]; then
		set -- "$@" -g "$GID"
		if [ -n "$CLIENT_USER" ] && [ "$CLIENT_USER" != "h1" ]; then
			set -- "$@" -u "$CLIENT_USER"
		fi
		if [ -n "$ALIAS" ]; then
			set -- "$@" --alias "$ALIAS"
		fi
	else
		set -- "$@" -u "$CLIENT_USER"
	fi

	[ -n "$HOST_TYPE" ] && set -- "$@" -t "$HOST_TYPE"
	[ -n "$LOCATION" ] && set -- "$@" --location "$LOCATION"
	[ -n "$SYS_ID_FILE" ] && set -- "$@" --sys-id-file "$SYS_ID_FILE"
	[ -n "$MEM_LIMIT" ] && set -- "$@" --mem-limit "$MEM_LIMIT"
	[ -n "$IFACE" ] && set -- "$@" -i "$IFACE"
	[ -n "$EXCLUDE_IFACE" ] && set -- "$@" -e "$EXCLUDE_IFACE"
	[ -n "$CA_CERT" ] && set -- "$@" --ca-cert "$CA_CERT"
	[ "$INSECURE" = "1" ] && set -- "$@" -k
	[ "$USE_JSON" = "1" ] && set -- "$@" --json
	[ "$DISABLE_TUPD" = "1" ] && set -- "$@" --disable-tupd
	[ "$DISABLE_PING" = "1" ] && set -- "$@" --disable-ping
	[ "$DISABLE_EXTRA" = "1" ] && set -- "$@" --disable-extra
	[ "$DISABLE_NOTIFY" = "1" ] && set -- "$@" --disable-notify

	(
		_stop_requested=0
		_child_pid=""
		_sleep_pid=""

		_on_signal() {
			_stop_requested=1
			if [ -n "$_child_pid" ]; then
				kill -TERM "$_child_pid" 2>/dev/null || true
			fi
			if [ -n "$_sleep_pid" ]; then
				kill -TERM "$_sleep_pid" 2>/dev/null || true
			fi
		}

		trap '' HUP
		trap '_on_signal' TERM INT

		while [ "$_stop_requested" -eq 0 ]; do
			"$BIN" "$@" &
			_child_pid=$!
			printf '%s\n' "$_child_pid" > "$PID_FILE"

			if [ "$_stop_requested" -ne 0 ]; then
				kill -TERM "$_child_pid" 2>/dev/null || true
				break
			fi

			wait "$_child_pid"
			_child_rc=$?

			if [ "$_stop_requested" -ne 0 ]; then
				break
			fi

			_child_pid=""
			_ts=$(date -u '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || printf 'unknown-time')
			printf '[%s] stat_client exited (rc=%s), respawning in %ss\n' "$_ts" "$_child_rc" "$RESPAWN_DELAY"

			if [ "$_stop_requested" -ne 0 ]; then
				break
			fi

			sleep "$RESPAWN_DELAY" &
			_sleep_pid=$!
			if [ "$_stop_requested" -ne 0 ]; then
				kill -TERM "$_sleep_pid" 2>/dev/null || true
				break
			fi
			wait "$_sleep_pid" 2>/dev/null || true
			_sleep_pid=""
		done

		# Leave $PID_FILE intact so do_stop() (or status) still sees any slow/stubborn child;
		# do_stop() removes both PID files only after confirming both watchdog and child are dead.
		rm -f "$WATCHDOG_PID_FILE"
	) >>"$LOG_FILE" 2>&1 </dev/null &

	_wd_pid=$!
	printf '%s\n' "$_wd_pid" > "$WATCHDOG_PID_FILE"

	sleep 1
	if is_pid_running "$WATCHDOG_PID_FILE"; then
		_cli_pid=$(read_pid "$PID_FILE" 2>/dev/null || echo "starting")
		printf 'stat_client started (bin=%s, pid=%s, watchdog=%s, log=%s)\n' "$BIN" "$_cli_pid" "$_wd_pid" "$LOG_FILE"
		return 0
	fi

	printf 'ERROR: stat_client watchdog exited immediately; inspect %s\n' "$LOG_FILE" >&2
	rm -f "$PID_FILE" "$WATCHDOG_PID_FILE"
	return 1
}

do_stop() {
	_stopped_any=0
	_stop_failed=0

	# Snapshot client PID before signaling watchdog so premature exit/update cannot hide it
	_cli_pid_pre=$(read_pid "$PID_FILE" 2>/dev/null || true)
	_wd_pid=$(read_pid "$WATCHDOG_PID_FILE" 2>/dev/null || true)

	# 1. Stop watchdog first to prevent respawn race
	if [ -n "$_wd_pid" ]; then
		if ! stop_pid "$_wd_pid" 5; then
			_stop_failed=1
		fi
	fi

	# 2. Re-read PID_FILE after watchdog exits (catches any microsecond respawn before SIGTERM)
	_cli_pid_post=$(read_pid "$PID_FILE" 2>/dev/null || true)

	# 3. Stop post-watchdog child PID and (if distinct) pre-snapshot child PID
	if [ -n "$_cli_pid_post" ]; then
		if ! stop_pid "$_cli_pid_post" 5; then
			_stop_failed=1
		fi
	fi
	if [ -n "$_cli_pid_pre" ] && [ "$_cli_pid_pre" != "$_cli_pid_post" ]; then
		if ! stop_pid "$_cli_pid_pre" 5; then
			_stop_failed=1
		fi
	fi

	# 4. Only remove PID files after confirming both watchdog and client PIDs are dead
	_wd_alive=0
	_cli_alive=0
	if [ -n "$_wd_pid" ] && kill -0 "$_wd_pid" 2>/dev/null; then
		_wd_alive=1
	fi
	if [ -n "$_cli_pid_post" ] && kill -0 "$_cli_pid_post" 2>/dev/null; then
		_cli_alive=1
	fi
	if [ -n "$_cli_pid_pre" ] && [ "$_cli_pid_pre" != "$_cli_pid_post" ] && kill -0 "$_cli_pid_pre" 2>/dev/null; then
		_cli_alive=1
	fi

	if [ "$_wd_alive" -eq 0 ]; then
		rm -f "$WATCHDOG_PID_FILE"
	fi
	if [ "$_cli_alive" -eq 0 ]; then
		rm -f "$PID_FILE"
	fi

	if [ "$_stop_failed" -ne 0 ] || [ "$_wd_alive" -ne 0 ] || [ "$_cli_alive" -ne 0 ]; then
		printf 'ERROR: failed to stop stat_client (watchdog=%s, pid=%s)\n' "${_wd_pid:-none}" "${_cli_pid_post:-${_cli_pid_pre:-none}}" >&2
		return 1
	fi

	if [ "$_stopped_any" -eq 1 ]; then
		printf 'stat_client stopped\n'
	else
		printf 'stat_client is not running\n'
	fi
	return 0
}

do_status() {
	_cli_up=0
	_wd_up=0
	_cli_pid=""
	_wd_pid=""

	if is_pid_running "$PID_FILE"; then
		_cli_up=1
		_cli_pid=$(read_pid "$PID_FILE")
	fi
	if is_pid_running "$WATCHDOG_PID_FILE"; then
		_wd_up=1
		_wd_pid=$(read_pid "$WATCHDOG_PID_FILE")
	fi

	if [ "$_cli_up" -eq 1 ] || [ "$_wd_up" -eq 1 ]; then
		printf 'stat_client is running (pid=%s, watchdog=%s, bin=%s)\n' "${_cli_pid:-none}" "${_wd_pid:-none}" "$BIN"
		return 0
	fi

	printf 'stat_client is stopped\n'
	return 3
}

case "${1:-}" in
	start)
		do_start
		;;
	stop)
		do_stop
		;;
	restart)
		do_stop && do_start
		;;
	status)
		do_status
		;;
	*)
		printf 'Usage: %s {start|stop|restart|status}\n' "$0" >&2
		exit 2
		;;
esac
