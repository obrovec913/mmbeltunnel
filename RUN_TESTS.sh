#!/bin/bash

################################################################
# Пароль админа постгрес (пользователя с именем postgres)
POSTGRES_USER_PASS=kali
# Предел случайной задержки перед запуском нового psql
RANDOM_START_DELAY=5
# Предел случайной задержки при выполнении запроса в БД
RANDOM_QUERY_DELAY=20
################################################################

if [[ -n "${DISPLAY}" ]] && [[ -z "${COLORTERM}" ]]; then
	x-terminal-emulator -e $0 $*
	exit
fi

if [[ $(id -u) != 0 ]]; then
	sudo $0 $*
	exit
fi

for DEP in tmux htop; do
	command -v ${DEP}  &>/dev/null || (apt update; apt install ${DEP} --yes)
	command -v ${DEP}  &>/dev/null || exit
done

cd $(dirname $0)
SDIR=$(pwd)
echo "SDIR=${SDIR};"

TUNNEL_CONFIG=$(tr -d '\r' < /opt/mmbeltunnel/share/config.ini | tr '\n' '\f')

TUNNEL_CLIENT_IP=$(sed -r 's|^.*client:\{.*\f\s*server_ip\s*=\s*"([^"]+)".*$|\1|g' <<<"${TUNNEL_CONFIG}")
echo "TUNNEL_CLIENT_IP=${TUNNEL_CLIENT_IP};" >&2
TUNNEL_CLIENT_PORT=$(sed -r 's|^.*client:\{.*\f\s*server_unencrypted_port\s*=\s*([0-9]+)\s*;.*$|\1|g' <<<"${TUNNEL_CONFIG}")
echo "TUNNEL_CLIENT_PORT=${TUNNEL_CLIENT_PORT};" >&2
TUNNEL_SERVER_IP=$(sed -r 's|^.*server:\{.*\f\s*ip_address\s*=\s*"([^"]+)"\s*;.*$|\1|g' <<<"${TUNNEL_CONFIG}")
echo "TUNNEL_SERVER_IP=${TUNNEL_SERVER_IP};" >&2
TUNNEL_SERVER_PORT=$(sed -r 's|^.*server:\{.*\f\s*unencrypted_port\s*=\s*([0-9]+)\s*;.*$|\1|g' <<<"${TUNNEL_CONFIG}")
echo "TUNNEL_SERVER_PORT=${TUNNEL_SERVER_PORT};" >&2
TUNNEL_COMMON_PORT=$(sed -r 's|^.*server:\{.*\f\s*encrypted_port\s*=\s*([0-9]+)\s*;.*$|\1|g' <<<"${TUNNEL_CONFIG}")
echo "TUNNEL_COMMON_PORT=${TUNNEL_COMMON_PORT};" >&2
#read -sn1; exit

case "$1" in
	"")
		tmux attach -t "mmtun" || \
		tmux set -g mouse on \; \
			new-session -s "mmtun" "$0 0"\; \
			split-window -h "$0 1" \; \
			split-window -v "$0 2" \; \
			split-window -v "$0 3" \; \
			select-pane -t 0 \; \
			split-window -v "$0 4" \; \
			split-window -v "$0 5" \; \
			select-pane -t 0 \; \
			select-layout 'a18b,282x69,0,0{141x69,0,0[141x21,0,0,0,141x23,0,22,5,141x23,0,46,6],140x69,142,0[140x21,142,0,1,140x23,142,22,3,140x23,142,46,4]}'
		;;
	"0")
		sleep ${RANDOM_START_DELAY}
		export k=0
		time \
		while sleep $(( $RANDOM % ${RANDOM_START_DELAY} )); do
			k=$(( k + 1 ))
			(
				SL=$(( $RANDOM % ${RANDOM_QUERY_DELAY} ))
				QUERY="SELECT count(*) FROM pg_catalog.pg_stat_activity sa WHERE application_name='psql' AND pid != pg_backend_pid();"
				PSQLQRES=$(sudo -u $SUDO_USER psql postgres://postgres${POSTGRES_USER_PASS:+:${POSTGRES_USER_PASS}}@${TUNNEL_CLIENT_IP}:${TUNNEL_CLIENT_PORT}/ -w -t -A -c "${QUERY}")
				echo "${PSQLQRES}|$?"
			) &
		done 2>&1 | tee TEST_LOG_$(date +'%Y-%m-%d_%H%M%S').csv
		;;
	"1")
		htop -F mmbeltunnel -F bin/psql
		;;
	"2")
		watch "netstat -tpn | grep -E ':(${TUNNEL_CLIENT_PORT}|${TUNNEL_SERVER_PORT}|${TUNNEL_COMMON_PORT})'"
		;;
	"3")
		QUERY="SELECT 'Connected psql clients: ' || count(pid) FROM pg_catalog.pg_stat_activity sa WHERE application_name='psql' AND pid != pg_backend_pid(); SELECT datname, pid, query_start, state_change, state, query FROM pg_catalog.pg_stat_activity sa WHERE application_name='psql' AND pid != pg_backend_pid();"
		while sleep 1; do printf '\033[2J\033[3J' >/proc/$$/fd/1; echo "${QUERY}"; done | sudo -u $SUDO_USER psql postgres://postgres${POSTGRES_USER_PASS:+:${POSTGRES_USER_PASS}}@${TUNNEL_SERVER_IP}:${TUNNEL_SERVER_PORT}/ -t -A
		;;
	"4")
		${SDIR}/mmbeltunnel -en
		read -sn1
		;;
	"5")
		${SDIR}/mmbeltunnel -de
		read -sn1
		;;
esac
