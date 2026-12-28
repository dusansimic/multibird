#!/bin/sh
# {{.Name}} for the NetBird daemons of multibird. Written by "multibird install".
#
# NetBird selects its iptables firewall manager if "iptables -t filter -S"
# succeeds. That manager uses the same NETBIRD-* chains in each daemon, so one
# daemon deletes the rules of another. Without iptables in PATH, NetBird writes
# nftables rules into the tables of iptables: iptables can then not read them, and
# all daemons share the same rules. This script refuses that one command, so that
# NetBird selects nftables, and passes all other commands to the real program,
# which gives each daemon its own rules.

refuse() {
	echo "multibird: {{.Name}} -t filter -S is refused, so that NetBird uses nftables" >&2
	exit 1
}

if [ "${1-}" = -t ] && [ "${2-}" = filter ] && [ "${3-}" = -S ]; then
	case "$#:${4-}" in
	3:) refuse ;;
	4:--wait) refuse ;;
	5:--wait)
		case $5 in
		'' | *[!0-9]*) ;;
		*) refuse ;;
		esac
		;;
	esac
fi

for dir in {{range .Dirs}}'{{.}}' {{end}}; do
	program="$dir/{{.Name}}"
	# Never run this script again, also not through a link.
	if [ -x "$program" ] && ! [ "$program" -ef "$0" ]; then
		exec "$program" "$@"
	fi
done
# NetBird takes this as a computer without {{.Name}}.
echo "multibird: {{.Name}} is not installed" >&2
exit 127
