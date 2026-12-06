#!/bin/sh
# Executable smoke test for a disposable Linux container (no network
# privileges needed). Usage: smoke.sh /path/to/cerbix-relay /path/to/configs
# Prints one "name exit=N" line per step and fails if any code is unexpected.
set -u
bin=$1
cfg=$2
work=$(mktemp -d)
fail=0
expect() { # name want got
	echo "$1 exit=$3 (want $2)"
	[ "$3" -eq "$2" ] || fail=1
}
"$bin" --help >/dev/null; expect help 0 $?
"$bin" --version; expect version 0 $?
"$bin" --check-config --config "$cfg/example.json"; expect check-active 0 $?
echo '{"schema_version": 1}' > "$work/inert.json"
"$bin" --check-config --config "$work/inert.json"; expect check-inert 0 $?
sed 's/"query_port": 41900/"query_port": 1900/' "$cfg/example.json" > "$work/invalid.json"
"$bin" --check-config --config "$work/invalid.json"; expect check-invalid 2 $?
"$bin" --check-config --config "$work/absent.json"; expect check-missing 2 $?
"$bin" --check-config; expect no-config 2 $?
"$bin" --config "$work/inert.json" extra 2>/dev/null; expect positional 2 $?
"$bin" --bogus 2>/dev/null; expect unknown-flag 2 $?
"$bin" --version --check-config 2>/dev/null; expect conflict 2 $?
# Inert execution: runs until SIGTERM, then exits 0.
"$bin" --config "$work/inert.json" & pid=$!
sleep 1
kill -TERM "$pid"; wait "$pid"; expect inert-sigterm 0 $?
"$bin" --config "$work/inert.json" & pid=$!
sleep 1
kill -INT "$pid"; wait "$pid"; expect inert-sigint 0 $?
# Active configuration whose synthetic interfaces do not exist: startup fails.
"$bin" --config "$cfg/example.json"; expect active-missing-interfaces 1 $?
rm -rf "$work"
echo "smoke result fail=$fail"
exit $fail
