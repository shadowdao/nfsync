#!/bin/bash
# nfsync load test: the built-in proxy against HAProxy (design note
# docs/design/builtin-proxy.md section 8.4). Creates AWS resources (see
# terraform/main.tf), runs the scenarios through SSM, downloads the results
# to results/RUN_ID/ and destroys everything.
#
#   test/load/run.sh all              up, every stack in parallel, fetch, down
#   test/load/run.sh up | build | down
#   test/load/run.sh stack NAME       the scenarios for one stack (after up)
#   test/load/run.sh remote [NAME...] the same, run on each stack's load
#                                     generator (no local credentials needed
#                                     while it runs); then status, fetch
#   test/load/run.sh ssm|send|wait    one command on one host
#
# Needs: aws CLI with credentials, terraform, jq, Go. Region: $AWS_REGION
# (default us-east-1). Costs: about 8 instances and 2 NLBs for 3-4 hours.
#
# Environment (durations in seconds):
#   RUN_ID       default: date-based     STACKS   default: "c7g t4g"
#   ENGINES      default: "haproxy nfsync"
#   STEP         L1 step length (15)     L3_SECS  per latency run (60)
#   L4_SECS      L4 and L5 each (300)    SOAK     L7 (1200)
#   L2_SECS      iperf3 (60)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tf="$here/terraform"
export AWS_REGION=${AWS_REGION:-us-east-1}
export AWS_PAGER=""
RUN_ID=${RUN_ID:-$(cat "$here/.run_id" 2>/dev/null || date -u +%m%d%H%M)}
echo "$RUN_ID" >"$here/.run_id"
STACKS=${STACKS:-c7g t4g}
ENGINES=${ENGINES:-haproxy nfsync}
STEP=${STEP:-15} L2_SECS=${L2_SECS:-60} L3_SECS=${L3_SECS:-60} L4_SECS=${L4_SECS:-300} SOAK=${SOAK:-1200}
out="$here/results/$RUN_ID"
mkdir -p "$out"

log() { echo "$(date -u +%H:%M:%S) $*" >&2; }

# The Terraform outputs; from $LT_OUTPUTS (terraform output -json) when set,
# so a stack can be driven from a rig host under its instance role.
tfo() {
	if [[ -n ${LT_OUTPUTS:-} ]]; then
		jq -c --arg k "$1" '.[$k].value' "$LT_OUTPUTS"
	else
		terraform -chdir="$tf" output -json "$1"
	fi
}
bucket() { tfo bucket | jq -r .; }
iid() { tfo hosts | jq -r --arg h "$1" '.[$h].id'; }
ip() { tfo hosts | jq -r --arg h "$1" '.[$h].ip'; }

# ssm_send HOST TIMEOUT COMMAND...: starts host.sh COMMAND on HOST, prints the command id.
ssm_send() {
	local host=$1 to=$2 b
	shift 2
	b=$(bucket)
	local cmd="aws s3 cp --quiet s3://$b/bin/host.sh /opt/lt/host.sh && chmod +x /opt/lt/host.sh && /opt/lt/host.sh $b $*"
	aws ssm send-command --instance-ids "$(iid "$host")" --document-name AWS-RunShellScript \
		--parameters "$(jq -nc --arg c "$cmd" --arg t "$to" '{commands: [$c], executionTimeout: [$t]}')" \
		--output-s3-bucket-name "$b" --output-s3-key-prefix "ssm/$host" \
		--query Command.CommandId --output text
}

# ssm_wait HOST ID: waits, prints stdout; fails if the command failed.
ssm_wait() {
	local host=$1 id=$2 st inv
	while :; do
		inv=$(aws ssm get-command-invocation --command-id "$id" --instance-id "$(iid "$host")" --output json 2>/dev/null || echo '{"Status":"Pending"}')
		st=$(jq -r .Status <<<"$inv")
		case $st in
		Pending | InProgress | Delayed) sleep 3 ;;
		*) break ;;
		esac
	done
	jq -r .StandardOutputContent <<<"$inv"
	if [[ $st != Success ]]; then
		log "$host: $st: $(jq -r .StandardErrorContent <<<"$inv" | tail -5)"
		return 1
	fi
}

# ssm HOST TIMEOUT COMMAND...: both.
ssm() {
	local id
	id=$(ssm_send "$@")
	ssm_wait "$1" "$id"
}

build() {
	local d="$here/.build"
	rm -rf "$d"
	mkdir -p "$d"
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o "$d/nfsync" ./cmd/nfsync)
	(cd "$repo" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o "$d/loadgen" ./test/load/loadgen)
	cp "$repo/packaging/systemd/nfsync-proxy.service" "$d/"
	cp "$repo/packaging/sysusers.d/nfsync-proxy.conf" "$d/sysusers-nfsync-proxy.conf"
	cp "$here/host.sh" "$d/"
	aws s3 cp --quiet --recursive "$d/" "s3://$(bucket)/bin/"
	git -C "$repo" rev-parse HEAD >"$out/commit"
}

up() {
	terraform -chdir="$tf" init -input=false >/dev/null
	local stacks
	stacks=$(for s in $STACKS; do printf '%s ' "$s"; done)
	log "terraform apply (run $RUN_ID, stacks: $stacks)"
	terraform -chdir="$tf" apply -input=false -auto-approve -var "run_id=$RUN_ID" \
		-var "stacks=$(stacks_var)" >"$out/terraform-apply.log"
	build
	log "waiting for SSM and host setup"
	local h
	for h in $(tfo hosts | jq -r 'keys[]'); do
		for _ in $(seq 120); do
			[[ $(aws ssm describe-instance-information --filters "Key=InstanceIds,Values=$(iid "$h")" \
				--query 'length(InstanceInformationList)' --output text) == 1 ]] && break
			sleep 5
		done
	done
	for h in $(tfo hosts | jq -r 'keys[]'); do
		# user data builds HAProxy on the proxy hosts: allow 15 minutes.
		ssm "$h" 1200 "fetch; for i in \$(seq 180); do [ -f /var/lib/nfsync-lt/ready ] && exit 0; sleep 5; done; exit 1" >/dev/null &
	done
	wait
	for s in $STACKS; do
		ssm "$s-backend" 120 backend-start >/dev/null
		ssm "$s-proxy" 300 proxy-install "$(ip "$s-backend")" >/dev/null
		ssm "$s-loadgen" 120 lists >/dev/null
		ssm "$s-proxy" 60 version | tee "$out/$s-proxy-version"
	done
	tfo hosts >"$out/hosts.json"
	log "up"
}

stacks_var() {
	local all='{"c7g":{"proxy":"c7g.large","loadgen":"c7g.4xlarge","backend":"c7g.2xlarge"},"t4g":{"proxy":"t4g.small","loadgen":"c7g.2xlarge","backend":"c7g.xlarge"}}'
	jq -c --arg s "$STACKS" '. as $a | reduce ($s | split(" ") | map(select(. != ""))[]) as $k ({}; .[$k] = $a[$k])' <<<"$all"
}

down() {
	log "terraform destroy"
	terraform -chdir="$tf" destroy -input=false -auto-approve -var "run_id=$RUN_ID" -var "stacks=$(stacks_var)" >"$out/terraform-destroy.log"
	rm -f "$here/.run_id"
	rm -rf "$here/.build"
	log "down"
}

# fetch_results: everything the hosts uploaded.
fetch_results() {
	aws s3 cp --quiet --recursive "s3://$(bucket)/results/" "$out/"
}

# ---- scenarios ----

rates_for() {
	case $1 in
	c7g) echo "2000 5000 10000 15000 20000 25000 27500 30000 32500 35000 37500 40000 45000" ;;
	*) echo "1000 2000 4000 6000 8000 10000 12000 15000 17500 20000 22500 25000" ;;
	esac
}

# max_rate TAG: highest passing step of a ramp result.
max_rate() {
	jq -s '[.[] | select(.error_pct <= 0.1 and .achieved_rate >= 0.95 * .target_rate) | .target_rate] | max // 0' "$out/$1.json"
}

stack() {
	local s=$1 p="$1-proxy" g="$1-loadgen" e t pip bip nlb src
	pip=$(ip "$p")
	bip=$(ip "$s-backend")
	nlb=$(tfo nlb | jq -r --arg s "$s" '.[$s]')
	src="-src-list /opt/lt/lists/stable.txt"
	exec > >(tee -a "$out/$s.log") 2>&1
	log "[$s] proxy $pip backend $bip nlb $nlb"

	# Baselines without a proxy.
	ssm "$g" 600 load "$s-base-L3-1k" lat -addr "$bip:9000" -conns 100 -rate 1000 -duration "${L3_SECS}s"
	ssm "$g" 600 load "$s-base-L3-10k" lat -addr "$bip:9000" -conns 100 -rate 10000 -duration "${L3_SECS}s"
	ssm "$g" 600 iperf "$s-base-L2" "$bip" 5201 "$L2_SECS"

	# L1 twice per engine, in alternating order (A B B A), the rest once.
	local order round=0
	order="$ENGINES $(echo "$ENGINES" | tr ' ' '\n' | tac | tr '\n' ' ')"
	for e in $order; do
		round=$((round + 1))
		t="$s-$e-r$round"
		log "[$s] $e round $round: L1"
		ssm "$p" 120 engine-start "$e"
		ssm "$p" 60 sample-start "$e" "$t-L1"
		ssm "$g" 3600 ramp "$t-L1-plain" "$pip:8443" "$STEP" "\"$(rates_for "$s")\""
		ssm "$g" 3600 ramp "$t-L1-lists" "$pip:8444" "$STEP" "\"$(rates_for "$s")\"" $src
		ssm "$g" 3600 ramp "$t-L1-pv2" "$pip:8445" "$STEP" "\"$(rates_for "$s")\""
		ssm "$g" 3600 ramp "$t-L1-nlb" "$nlb:8443" "$STEP" "\"$(rates_for "$s")\""
		ssm "$p" 120 sample-stop "$t-L1"
		fetch_results
		# The rest only once per engine, in the first half of the order.
		if ((round > $(wc -w <<<"$ENGINES"))); then
			continue
		fi

		log "[$s] $e: L2, L3"
		ssm "$p" 60 sample-start "$e" "$t-L23"
		ssm "$g" 1200 iperf "$t-L2" "$pip" 5201 "$L2_SECS"
		ssm "$g" 600 load "$t-L3-plain-1k" lat -addr "$pip:8443" -conns 100 -rate 1000 -duration "${L3_SECS}s"
		ssm "$g" 600 load "$t-L3-plain-10k" lat -addr "$pip:8443" -conns 100 -rate 10000 -duration "${L3_SECS}s"
		ssm "$g" 600 load "$t-L3-lists-1k" lat -addr "$pip:8444" -conns 100 -rate 1000 -duration "${L3_SECS}s" $src
		ssm "$g" 600 load "$t-L3-lists-10k" lat -addr "$pip:8444" -conns 100 -rate 10000 -duration "${L3_SECS}s" $src
		ssm "$g" 600 load "$t-L3-pv2-10k" lat -addr "$pip:8445" -conns 100 -rate 10000 -duration "${L3_SECS}s"
		ssm "$g" 600 load "$t-L3-nlb-1k" lat -addr "$nlb:8443" -conns 100 -rate 1000 -duration "${L3_SECS}s"
		ssm "$g" 600 load "$t-L3-nlb-10k" lat -addr "$nlb:8443" -conns 100 -rate 10000 -duration "${L3_SECS}s"
		ssm "$p" 120 sample-stop "$t-L23"

		log "[$s] $e: L4, L5"
		ssm "$p" 120 engine-start "$e" # fresh process: L4 memory from a clean start
		ssm "$p" 60 sample-start "$e" "$t-L45"
		local hid hold=$((60 + 2 * L4_SECS + 2 * L3_SECS + 300))
		hid=$(ssm_send "$g" $((hold + 600)) load "$t-L45-hold" hold -addr "$pip:8444" -conns 50000 -active 1000 -open-rate 2000 -duration "${hold}s" $src)
		sleep 60 # 50k connections at 2000/s
		ssm "$g" 600 load "$t-L4-lat" lat -addr "$pip:8444" -conns 100 -rate 1000 -duration "${L3_SECS}s" $src
		sleep "$L4_SECS"
		ssm "$p" 60 lists-loop-start "$e" "$t-L5" $((L4_SECS + L3_SECS + 60)) 10
		sleep 30
		ssm "$g" 600 load "$t-L5-lat" lat -addr "$pip:8444" -conns 100 -rate 1000 -duration "${L3_SECS}s" $src
		sleep "$L4_SECS"
		ssm "$p" 60 lists-loop-stop "$t-L5"
		ssm_wait "$g" "$hid"
		ssm "$p" 120 sample-stop "$t-L45"
		fetch_results

		# L6: half of HAProxy's maximum (plain), during two upgrades/reloads.
		local l6
		l6=$(($(max_rate "$s-haproxy-r1-L1-plain" 2>/dev/null || echo 2000) / 2))
		((l6 > 0)) || l6=1000
		log "[$s] $e: L6 at $l6/s"
		ssm "$p" 120 engine-start "$e"
		ssm "$p" 60 sample-start "$e" "$t-L6"
		local rid
		rid=$(ssm_send "$g" 600 load "$t-L6" rate -addr "$pip:8443" -rate "$l6" -duration 70s)
		sleep 20
		ssm "$p" 120 engine-reload "$e"
		sleep 20
		ssm "$p" 120 engine-reload "$e"
		ssm_wait "$g" "$rid"
		ssm "$p" 120 sample-stop "$t-L6"

		# L7: soak at 70 % of this engine's L1 maximum with 10k connections.
		local l7
		l7=$(($(max_rate "$t-L1-plain") * 7 / 10))
		((l7 > 0)) || l7=1000
		log "[$s] $e: L7 at $l7/s for ${SOAK}s"
		ssm "$p" 120 engine-start "$e"
		ssm "$p" 60 sample-start "$e" "$t-L7"
		hid=$(ssm_send "$g" $((SOAK + 900)) load "$t-L7-hold" hold -addr "$pip:8444" -conns 10000 -active 1000 -open-rate 2000 -duration "$((SOAK + 30))s" $src)
		sleep 10
		ssm "$g" $((SOAK + 600)) load "$t-L7-rate" rate -addr "$pip:8443" -rate "$l7" -duration "${SOAK}s"
		ssm_wait "$g" "$hid"
		ssm "$p" 120 sample-stop "$t-L7"
		fetch_results
	done
	ssm "$p" 60 engine-stop
	log "[$s] done"
}

# remote STACK...: run each stack on its own load generator (systemd unit
# lt-ctl-STACK) under the instance role, so a run of several hours does not
# depend on this machine or its (often short-lived) credentials. Results go
# to the bucket as usual: `status` shows progress, `fetch` downloads them.
remote() {
	local b s
	b=$(bucket)
	if [[ -n ${LT_OUTPUTS:-} ]]; then cp "$LT_OUTPUTS" "$out/outputs.json"; else terraform -chdir="$tf" output -json >"$out/outputs.json"; fi
	aws s3 cp --quiet "$here/run.sh" "s3://$b/ctl/run.sh"
	aws s3 cp --quiet "$out/outputs.json" "s3://$b/ctl/outputs.json"
	for s in "$@"; do
		ssm "$s-loadgen" 120 ctl-start "$s" "$RUN_ID" "STEP=$STEP" "L2_SECS=$L2_SECS" "L3_SECS=$L3_SECS" \
			"L4_SECS=$L4_SECS" "SOAK=$SOAK" "\"ENGINES=$ENGINES\""
		log "[$s] started on $s-loadgen"
	done
}

case ${1:-} in
up) up ;;
remote)
	shift
	remote "${@:-$STACKS}"
	;;
status)
	for s in $STACKS; do ssm "$s-loadgen" 60 ctl-status "$s"; done
	;;
down) down ;;
build) build ;;
fetch) fetch_results ;;
stack) stack "$2" ;;
ssm)
	shift
	ssm "$@"
	;;
send) # HOST TIMEOUT COMMAND...: start without waiting; prints the command id
	shift
	ssm_send "$@"
	;;
wait) # HOST ID
	ssm_wait "$2" "$3"
	;;
all)
	trap down EXIT
	up
	for s in $STACKS; do
		stack "$s" &
	done
	wait
	fetch_results
	;;
*)
	sed -n '2,20p' "$0"
	exit 2
	;;
esac
