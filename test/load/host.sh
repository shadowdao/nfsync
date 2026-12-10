#!/bin/bash
# nfsync load test: runs on the test hosts (through SSM, as root).
# run.sh uploads it with the binaries to s3://$BUCKET/ and calls
#   host.sh BUCKET COMMAND [ARGS...]
set -euo pipefail
bucket=$1 cmd=$2
shift 2
lt=/opt/lt
res=/var/lib/nfsync-lt/results
mkdir -p "$lt" "$res"
export PATH=$lt:$PATH

put() { aws s3 cp --quiet "$1" "s3://$bucket/results/$2"; }

# Engine processes: the proxy's main process (and an upgrade's draining old
# one), or HAProxy's master and workers.
engine_pids() {
	case $1 in
	nfsync) pgrep -x nfsync || true ;;
	haproxy) pgrep -x haproxy || true ;;
	esac
}

wait_port() { # port, seconds
	for _ in $(seq "$2"); do
		ss -Hltn "sport = :$1" | grep -q . && return 0
		sleep 1
	done
	echo "port $1 not listening" >&2
	return 1
}

case $cmd in
fetch)
	aws s3 cp --quiet --recursive "s3://$bucket/bin/" "$lt/"
	chmod +x "$lt"/*
	;;

backend-start)
	systemctl stop lt-echo lt-echo-2 lt-echo-3 lt-echo-4 lt-echo-pv2 lt-iperf3 2>/dev/null || true
	systemd-run --unit lt-echo -p LimitNOFILE=1048576 "$lt/loadgen" echo -listen :9000
	systemd-run --unit lt-echo-2 -p LimitNOFILE=1048576 "$lt/loadgen" echo -listen :9010
	systemd-run --unit lt-echo-3 -p LimitNOFILE=1048576 "$lt/loadgen" echo -listen :9011
	systemd-run --unit lt-echo-4 -p LimitNOFILE=1048576 "$lt/loadgen" echo -listen :9012
	systemd-run --unit lt-echo-pv2 -p LimitNOFILE=1048576 "$lt/loadgen" echo -listen :9002 -proxy
	systemd-run --unit lt-iperf3 iperf3 -s -p 5201
	wait_port 9000 10 && wait_port 9012 10 && wait_port 9002 10 && wait_port 5201 10
	;;

proxy-install) # BACKEND_IP
	backend=$1
	install -m 0755 "$lt/nfsync" /usr/bin/nfsync
	install -m 0644 "$lt/nfsync-proxy.service" /etc/systemd/system/nfsync-proxy.service
	install -m 0644 "$lt/sysusers-nfsync-proxy.conf" /usr/lib/sysusers.d/nfsync-proxy.conf
	systemd-sysusers
	# GC trace into the journal: GC pause percentiles for L4 (design 8.4).
	mkdir -p /etc/systemd/system/nfsync-proxy.service.d
	printf '[Service]\nEnvironment=GODEBUG=gctrace=1\n' >/etc/systemd/system/nfsync-proxy.service.d/lt.conf
	# HAProxy (built by user data): master-worker, notify, reload with SIGUSR2;
	# the unit HAProxy ships (admin/systemd/haproxy.service.in) with the
	# LimitNOFILE the 0.2.0 drop-in set.
	mkdir -p /etc/haproxy-lt
	cat >/etc/systemd/system/haproxy-lt.service <<-'EOF'
	[Unit]
	Description=HAProxy (nfsync load test)
	After=network-online.target
	Wants=network-online.target
	
	[Service]
	Environment="CONFIG=/etc/haproxy-lt/haproxy.cfg" "PIDFILE=/run/haproxy-lt.pid"
	WorkingDirectory=/etc/haproxy-lt
	ExecStartPre=/usr/sbin/haproxy -f $CONFIG -c -q
	ExecStart=/usr/sbin/haproxy -Ws -f $CONFIG -p $PIDFILE
	ExecReload=/usr/sbin/haproxy -f $CONFIG -c -q
	ExecReload=/bin/kill -USR2 $MAINPID
	KillMode=mixed
	Restart=always
	SuccessExitStatus=143
	Type=notify
	LimitNOFILE=1048576
	RuntimeDirectory=haproxy
	
	[Install]
	WantedBy=multi-user.target
	EOF
	systemctl daemon-reload
	install -d -m 2750 -o root -g nfsync-proxy /run/nfsync/proxy
	cd "$lt"
	rm -rf lists cfg
	loadgen lists -out lists
	loadgen configs -lists lists -backend "$backend" -out cfg
	install -m 0640 -o root -g nfsync-proxy cfg/config.json /run/nfsync/proxy/config.json
	rm -rf /etc/haproxy-lt/lists
	cp -r cfg/haproxy/. /etc/haproxy-lt/
	echo "$backend" >"$lt/backend"
	;;

lists) # the same lists as the proxy host (same seed): the clients' sources
	cd "$lt"
	rm -rf lists
	loadgen lists -out lists
	;;

version)
	/usr/sbin/haproxy -v | sed -n 1p
	uname -r
	;;

engine-start) # ENGINE
	systemctl stop nfsync-proxy haproxy-lt 2>/dev/null || true
	sleep 1
	# Always the generated configs: a debug edit must not leak into a run.
	install -m 0640 -o root -g nfsync-proxy "$lt/cfg/config.json" /run/nfsync/proxy/config.json
	cp "$lt/cfg/haproxy/haproxy.cfg" /etc/haproxy-lt/haproxy.cfg
	case $1 in
	nfsync) systemctl start nfsync-proxy ;;
	haproxy) systemctl start haproxy-lt ;;
	esac
	wait_port 8443 30
	wait_port 8444 30
	sleep 5 # health checks: rise
	# One end-to-end check per listener.
	loadgen rate -addr 127.0.0.1:8443 -rate 50 -duration 1s | jq -e '.failed == 0' >/dev/null
	loadgen rate -addr 127.0.0.1:8445 -rate 50 -duration 1s | jq -e '.failed == 0' >/dev/null
	loadgen rate -addr 127.0.0.1:8444 -rate 50 -duration 1s -src-list "$lt/lists/stable.txt" | jq -e '.failed == 0' >/dev/null
	echo "engine $1 up: pids $(engine_pids "$1" | tr '\n' ' ')"
	;;

perf) # ENGINE SECONDS: CPU profile of the running engine (perf must be installed)
	pids=$(engine_pids "$1" | paste -sd,)
	perf record -q -F 499 -g -p "$pids" -o /tmp/perf.data -- sleep "$2" 2>/dev/null
	perf report -i /tmp/perf.data --stdio --no-children --percent-limit 1 --sort dso,symbol -g none 2>/dev/null | grep -v '^#' | grep -v '^$' | head -50
	echo "--- callers (children view)"
	perf report -i /tmp/perf.data --stdio --children --percent-limit 4 --sort symbol -g none 2>/dev/null | grep -v '^#' | grep -v '^$' | head -40
	;;

engine-stop)
	systemctl stop nfsync-proxy haproxy-lt 2>/dev/null || true
	;;

engine-reload) # ENGINE: binary upgrade (nfsync) / reload (HAProxy)
	case $1 in
	nfsync) systemctl reload nfsync-proxy ;;
	haproxy) systemctl reload haproxy-lt ;;
	esac
	;;

lists-update) # ENGINE VERSION: 10 % of both lists changed, then handed over
	engine=$1 version=$2
	cd "$lt"
	loadgen lists -out lists -change 10
	rm -rf cfg
	loadgen configs -lists lists -backend "$(cat backend)" -out cfg -version "$version"
	case $engine in
	nfsync)
		install -m 0640 -o root -g nfsync-proxy cfg/config.json /run/nfsync/proxy/.config.json.new
		mv /run/nfsync/proxy/.config.json.new /run/nfsync/proxy/config.json
		;;
	haproxy)
		# What nfsync 0.2.0 did: new ACL files, then a reload.
		cp cfg/haproxy/lists/*.acl /etc/haproxy-lt/lists/
		systemctl reload haproxy-lt
		;;
	esac
	;;

lists-loop) # ENGINE SECONDS INTERVAL: lists-update every INTERVAL seconds
	engine=$1 secs=$2 every=$3
	end=$((SECONDS + secs))
	v=100
	while ((SECONDS < end)); do
		v=$((v + 1))
		t0=$(date +%s.%N)
		"$0" "$bucket" lists-update "$engine" "$v"
		awk -v a="$t0" -v b="$(date +%s.%N)" -v v="$v" 'BEGIN{printf "{\"t\":%.3f,\"version\":%d,\"took\":%.3f}\n", a, v, b-a}'
		sleep "$every"
	done
	;;

sample-start) # ENGINE TAG
	engine=$1 tag=$2
	systemctl stop lt-sampler 2>/dev/null || true
	systemctl reset-failed lt-sampler 2>/dev/null || true
	date +%s >"$res/$tag.since"
	rm -f "$res/$tag.samples.jsonl"
	systemd-run --unit lt-sampler "$0" "$bucket" sample-loop "$engine" "$res/$tag.samples.jsonl"
	;;

sample-loop) # ENGINE FILE: one JSON line every 5 s
	engine=$1 out=$2
	hz=$(getconf CLK_TCK)
	n=0 pipes=0
	while :; do
		pids=$(engine_pids "$engine" | tr '\n' ' ')
		rss=0 fds=0 ticks=0 threads=0
		# Counting pipes reads every fd link: at 300k fds that takes
		# seconds of CPU, so only every 12th sample (once a minute).
		((n++ % 12 == 0)) && pipes=0
		for p in $pids; do
			r=$(awk '/^VmRSS/{print $2}' "/proc/$p/status" 2>/dev/null || echo 0)
			rss=$((rss + ${r:-0}))
			f=$(ls -U "/proc/$p/fd" 2>/dev/null | wc -l)
			fds=$((fds + f))
			if (((n - 1) % 12 == 0)); then
				pp=$(find "/proc/$p/fd" -lname 'pipe:*' 2>/dev/null | wc -l)
				pipes=$((pipes + pp))
			fi
			t=$(awk '{print $14+$15}' "/proc/$p/stat" 2>/dev/null || echo 0)
			ticks=$((ticks + ${t:-0}))
			th=$(awk '/^Threads/{print $2}' "/proc/$p/status" 2>/dev/null || echo 0)
			threads=$((threads + ${th:-0}))
		done
		read -r _ u ni s i w q sq st _ </proc/stat
		mem=$(awk '/^(MemAvailable|Slab|SUnreclaim|SReclaimable):/{gsub(":","",$1); printf "\"%s_kb\":%s,", $1, $2}' /proc/meminfo)
		ena=$(ethtool -S ens5 2>/dev/null | awk '/allowance_exceeded|conntrack_allowance_available/{gsub(":","",$1); printf "\"%s\":%s,", $1, $2}')
		sock=$(awk '/^TCP:/{printf "\"tcp_inuse\":%s,\"tcp_orphan\":%s,\"tcp_tw\":%s,\"tcp_alloc\":%s,\"tcp_mem_pages\":%s", $3,$5,$7,$9,$11}' /proc/net/sockstat)
		printf '{"t":%s,"pids":"%s","rss_kb":%d,"fds":%d,"pipes":%d,"threads":%d,"cpu_ticks":%d,"hz":%d,"host_busy":%d,"host_total":%d,%s%s}\n' \
			"$(date +%s)" "$pids" "$rss" "$fds" "$pipes" "$threads" "$ticks" "$hz" \
			$((u + ni + s + q + sq + st)) $((u + ni + s + i + w + q + sq + st)) "$mem$ena" "$sock" >>"$out"
		sleep 5
	done
	;;

sample-stop) # TAG: stop the sampler; upload the samples and the journal (GC trace)
	tag=$1
	systemctl stop lt-sampler 2>/dev/null || true
	systemctl reset-failed lt-sampler 2>/dev/null || true
	put "$res/$tag.samples.jsonl" "$tag.samples.jsonl"
	journalctl -q -o short-unix --since "@$(cat "$res/$tag.since")" -u nfsync-proxy -u haproxy-lt >"$res/$tag.journal" || true
	put "$res/$tag.journal" "$tag.journal"
	;;

lists-loop-start) # ENGINE TAG SECONDS INTERVAL
	systemctl stop lt-lists 2>/dev/null || true
	systemctl reset-failed lt-lists 2>/dev/null || true
	systemd-run --unit lt-lists -p StandardOutput="file:$res/$2.lists.jsonl" "$0" "$bucket" lists-loop "$1" "$3" "$4"
	;;

lists-loop-stop) # TAG
	systemctl stop lt-lists 2>/dev/null || true
	systemctl reset-failed lt-lists 2>/dev/null || true
	put "$res/$1.lists.jsonl" "$1.lists.jsonl"
	;;

load) # TAG LOADGEN-ARGS...: runs on the load generator
	tag=$1
	shift
	ulimit -n 1048576
	start=$(date +%s.%N)
	if ! loadgen "$@" >"$res/$tag.raw" 2>"$res/$tag.stderr"; then
		tail -5 "$res/$tag.stderr" >&2
		exit 1
	fi
	jq -c --argjson s "$start" --argjson e "$(date +%s.%N)" --arg tag "$tag" '. + {tag: $tag, start: $s, end: $e}' "$res/$tag.raw" >"$res/$tag.json"
	put "$res/$tag.json" "$tag.json"
	cat "$res/$tag.json"
	;;

ramp) # TAG ADDR SECONDS "RATE RATE ..." [LOADGEN-ARGS...]: L1 ramp, stops at the first failing step
	tag=$1 addr=$2 secs=$3 rates=$4
	shift 4
	: >"$res/$tag.json"
	for r in $rates; do
		line=$("$0" "$bucket" load "$tag-$r" rate -addr "$addr" -rate "$r" -duration "${secs}s" "$@") || break
		echo "$line" >>"$res/$tag.json"
		echo "$line" | jq -c '{target_rate, achieved_rate, error_pct, p99_ms: (.conn_latency.p99_us/1000)}'
		echo "$line" | jq -e '.error_pct <= 0.1 and .achieved_rate >= 0.95 * .target_rate' >/dev/null || break
		sleep 5 # let TIME_WAIT and the backlog settle between steps
	done
	put "$res/$tag.json" "$tag.json"
	;;

iperf) # TAG HOST PORT SECONDS
	tag=$1
	iperf3 -c "$2" -p "$3" -P 16 -t "$4" -J >"$res/$tag.json"
	put "$res/$tag.json" "$tag.json"
	jq -c '{gbps: (.end.sum_received.bits_per_second/1e9), retransmits: .end.sum_sent.retransmits}' "$res/$tag.json"
	;;

ctl-start) # STACK RUN_ID [VAR=VALUE...]: run.sh stack STACK on this host (see run.sh remote)
	s=$1 id=$2
	shift 2
	d=$lt/ctl
	mkdir -p "$d"
	aws s3 cp --quiet "s3://$bucket/ctl/run.sh" "$d/run.sh"
	aws s3 cp --quiet "s3://$bucket/ctl/outputs.json" "$d/outputs.json"
	chmod +x "$d/run.sh"
	echo "$id" >"$d/.run_id"
	envs=()
	for kv in "$@" LT_OUTPUTS=$d/outputs.json AWS_REGION=$(cloud-init query region 2>/dev/null || echo us-east-1); do
		envs+=(--setenv="$kv")
	done
	systemctl reset-failed "lt-ctl-$s" 2>/dev/null || true
	systemd-run --unit "lt-ctl-$s" "${envs[@]}" --property=StandardOutput=null \
		/bin/bash -c "$d/run.sh stack $s; rc=\$?; aws s3 cp --quiet $d/results/$id/$s.log s3://$bucket/results/$s.log; echo \"exit \$rc\" | aws s3 cp --quiet - s3://$bucket/results/$s.exit"
	;;
ctl-status) # STACK: progress of ctl-start
	echo "lt-ctl-$1: $(systemctl is-active "lt-ctl-$1" || true)"
	grep -hE '^[0-9]{2}:[0-9]{2}:[0-9]{2} |Failed|TimedOut' "$lt"/ctl/results/*/"$1".log 2>/dev/null | tail -4
	;;

*)
	echo "unknown command $cmd" >&2
	exit 2
	;;
esac
